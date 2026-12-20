import hashlib,pathlib,sys,zipfile
root=pathlib.Path(sys.argv[1]).resolve();out=pathlib.Path(sys.argv[2]).resolve();m=root/'SHA256SUMS.txt'
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
files=[p for p in sorted(root.rglob('*')) if p.is_file() and p!=m]
assert not any(p.is_symlink() for p in root.rglob('*'))
m.write_text(''.join(f'{sha(p)}  {p.relative_to(root).as_posix()}\n' for p in files))
with zipfile.ZipFile(out,'w',zipfile.ZIP_DEFLATED,compresslevel=3) as z:
 for p in files+[m]:z.write(p,p.relative_to(root).as_posix())
with zipfile.ZipFile(out) as z:
 rows=dict((v.split('  ',1)[1],v.split('  ',1)[0]) for v in z.read('SHA256SUMS.txt').decode().splitlines());assert len(z.namelist())==len(rows)+1 and set(z.namelist())==set(rows)|{'SHA256SUMS.txt'}
 for n,h in rows.items():
  with z.open(n) as f:assert hashlib.file_digest(f,'sha256').hexdigest()==h,n
print(out.name,len(rows),out.stat().st_size)
