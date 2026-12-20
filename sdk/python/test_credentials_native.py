"""Test the actual integrated signer and native CLI credential boundaries."""
import hashlib, os, pathlib, subprocess, sys, tempfile
B=pathlib.Path(sys.argv[1]).resolve(); APP=B/'hypervelocity'; SIGNER=B/'eva-signerd'
def run(*a, data=None):
    return subprocess.run([str(x) for x in a], input=data, capture_output=True, timeout=30)
def good(p):
    assert p.returncode==0,p.stderr
    return p.stdout
with tempfile.TemporaryDirectory(prefix='hv-rc3-cred-') as tmp:
    r=pathlib.Path(tmp); a=r/'a'; b=r/'b'; a.mkdir(mode=0o700); b.mkdir(mode=0o700)
    for d in (a,b):
        (d/'audit').mkdir(mode=0o700)
        out=good(run(APP,'keygen','-name',d/'id','-unlock',d/'unlock','-new-unlock','-signer',SIGNER))
        assert b'Ed25519 SHA-256' in out and b'ML-DSA-65 SHA-256' in out
        files=[d/'id.key',d/'id.pub',d/'unlock']; hashes=[hashlib.sha256(p.read_bytes()).digest() for p in files]
        assert run(APP,'keygen','-name',d/'id','-unlock',d/'unlock','-new-unlock','-signer',SIGNER).returncode!=0
        assert hashes==[hashlib.sha256(p.read_bytes()).digest() for p in files]
        assert (d/'unlock').stat().st_mode&0o077==0
    key=(a/'unlock').read_bytes(); candidate=os.urandom(32)
    p=run(SIGNER,'hv-key-check','-unlock-key',a/'unlock',data=key); assert p.returncode!=0 and key not in p.stdout+p.stderr
    p=run(SIGNER,'hv-key-check','-unlock-key',a/'unlock',data=candidate); assert good(p)==b'' and p.stderr==b''
    copied=a/'copy';copied.write_bytes(key);copied.chmod(0o600)
    cid=good(run(APP,'channel-id')).decode().strip()
    args=[APP,'connect','-addr','127.0.0.1:1','-pub',a/'id.pub','-key',a/'id.key','-unlock',a/'unlock','-peer',b/'id.pub','-signer',SIGNER,'-audit',a/'audit','-channel',cid,'-store',a/'not-created','-store-key',copied]
    p=run(*args);assert p.returncode!=0 and b'signer refused key separation check' in p.stderr and key not in p.stdout+p.stderr
    assert not (a/'not-created').exists() and not list((a/'audit').iterdir())
    missing=run(APP,'keygen','-name',a/'missing-id','-unlock',a/'unlock','-signer',r/'missing');assert missing.returncode!=0 and not (a/'missing-id.key').exists()
print('PASS native signer provisioning, exclusive no-overwrite, raw key separation, silent success, duplicate refusal before store or connection, missing-signer refusal')
