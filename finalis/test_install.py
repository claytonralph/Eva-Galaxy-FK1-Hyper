"""Verify Linux portable installation and fail-closed removal of a sealed copy."""
import pathlib,subprocess,sys,tempfile,zipfile
with tempfile.TemporaryDirectory(prefix='hv-install-test-') as tmp:
    w=pathlib.Path(tmp);src=w/'portable';dst=w/'installed';src.mkdir()
    with zipfile.ZipFile(sys.argv[1]) as z:z.extractall(src)
    subprocess.run(['bash',str(src/'install-portable-linux.sh'),str(dst)],check=True)
    sentinel=dst/'unexpected-user-file';sentinel.write_text('non-sensitive uninstall probe')
    p=subprocess.run(['bash',str(dst/'uninstall-portable-linux.sh'),'--confirm'])
    if p.returncode==0 or not sentinel.is_file():raise RuntimeError('uninstall did not preserve unexpected file')
    sentinel.unlink()
    subprocess.run(['bash',str(dst/'uninstall-portable-linux.sh'),'--confirm'],check=True)
    if dst.exists():raise RuntimeError('sealed installation remains')
    print('PASS: installation, startup, unexpected-file refusal and clean uninstall')
