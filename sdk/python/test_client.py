import os, pathlib, queue, socket, subprocess, sys, tempfile, time, unittest
from hvclient import Client, MAX_PAYLOAD, save_new
B=pathlib.Path(sys.argv.pop(1)).resolve()
APP=B/'hypervelocity'; SIGNER=B/'eva-signerd'
def run(*args): return subprocess.check_output([str(a) for a in args],text=True).strip()
def wait(c,name,timeout=30):
    until=time.monotonic()+timeout
    while time.monotonic()<until:
        e=c.event(timeout=max(.01,until-time.monotonic()))
        if e['event'] in ('error','client_error','exit') and e['event']!=name: raise AssertionError(e)
        if e['event']==name:return e
    raise TimeoutError(name)
class NativeTest(unittest.TestCase):
    def test_binary_and_recovery(self):
        with tempfile.TemporaryDirectory() as t:
            root=pathlib.Path(t); peers=[]
            try:
                for name in ('a','b'):
                    d=root/name; d.mkdir(mode=0o700); (d/'audit').mkdir(mode=0o700)
                    run(APP,'store-keygen','-out',d/'identity.unlock');run(APP,'keygen','-name',d/'identity','-unlock',d/'identity.unlock')
                    run(APP,'store-keygen','-out',d/'channel.unlock');run(APP,'init-store','-store',d/'store','-store-key',d/'channel.unlock')
                cid=run(APP,'channel-id')
                with socket.socket() as s:s.bind(('127.0.0.1',0)); addr='127.0.0.1:'+str(s.getsockname()[1])
                def start(name,mode,other):
                    d=root/name
                    c=Client(APP,mode=mode,addr=addr,channel=cid,pub=d/'identity.pub',key=d/'identity.key',unlock=d/'identity.unlock',peer=root/other/'identity.pub',signer=SIGNER,audit=d/'audit',store=d/'store',store_key=d/'channel.unlock');peers.append(c);return c
                def both():
                    b=start('b','listen','a');time.sleep(.4);a=start('a','connect','b');wait(a,'ready');wait(b,'ready');return a,b
                def receive(sender,receiver,data,seq):
                    wait(sender,'queued');m=wait(receiver,'message');self.assertEqual((m['seq'],m['data']),(seq,data));return m
                def commit(sender,receiver,seq):
                    receiver.commit(seq);wait(receiver,'committed');sender.flush();wait(sender,'peer_acknowledged')
                a,b=both();payload=bytes(range(256))*257;a.send(payload);receive(a,b,payload,1);commit(a,b,1)
                source=root/'file with spaces.bin';payload=bytes(range(256))*(MAX_PAYLOAD//256)+bytes(range(MAX_PAYLOAD%256));source.write_bytes(payload)
                b.send_file(source);m=receive(b,a,payload,1);out=root/'received.bin';save_new(out,m['data']);self.assertEqual(out.read_bytes(),payload)
                with self.assertRaises(FileExistsError):save_new(out,b'overwrite')
                commit(b,a,1)
                a.send(b'\x00\xff\n');receive(a,b,b'\x00\xff\n',2);a.abort();b.abort();time.sleep(.3)
                a,b=both();m=wait(b,'message');self.assertEqual((m['seq'],m['data']),(2,b'\x00\xff\n'));commit(a,b,2)
                a.close();self.assertEqual(wait(a,'exit')['code'],0);b.close();self.assertEqual(wait(b,'exit')['code'],0)
                print('PASS: binary bytes, maximum payload file, no overwrite, durable redelivery and manual commit')
            finally:
                for p in peers:p.abort()
if __name__=='__main__':unittest.main(verbosity=2)
