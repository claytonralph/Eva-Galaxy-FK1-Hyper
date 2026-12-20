"""Full 256 MiB local staging capacity, synthetic wire; NOT a network test."""
import hashlib, pathlib, struct, tempfile, time
from hvresume import CHUNK,LIMIT
from hvsecurestage import receive,generate_key
from test_resume_negative import MockWire,msg

def data(i):return struct.pack('!Q',i)*(CHUNK//8)
h=hashlib.sha256();count=LIMIT//CHUNK
for i in range(count):h.update(data(i))
digest=h.digest()
def frames():
    yield msg(1,b'B',struct.pack('!Q',LIMIT)+digest)
    for i in range(count):yield msg(i+2,b'D',struct.pack('!Q',i*CHUNK)+data(i))
    yield msg(count+2,b'E',digest)
with tempfile.TemporaryDirectory() as t:
    d=pathlib.Path(t);key=d/'key';dest=d/'out';generate_key(key);w=MockWire(frames());start=time.monotonic()
    assert receive(w,dest,'1'*64,key)==digest.hex();assert dest.stat().st_size==LIMIT
    with dest.open('rb') as f:assert hashlib.file_digest(f,'sha256').digest()==digest
    assert w.commits==list(range(1,count+3));assert not (d/'out.hv-secure-partial'/'data.enc').exists()
    print(f'PASS: {LIMIT:,} bytes, {count} encrypted chunks, {len(w.commits)} synthetic commits, exact SHA-256, {time.monotonic()-start:.3f}s; local staging only, no network')
