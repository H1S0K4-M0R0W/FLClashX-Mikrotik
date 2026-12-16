import tarfile,sys,json,os,hashlib
gateway="--gateway" in sys.argv
for arch,machine in [('amd64',62),('arm64',183)]:
 path='dist/flclashx-router-'+('gateway' if gateway else 'linux')+'-'+arch+'.tar'
 with tarfile.open(path) as t:
  def read(name):
   b=t.extractfile(name).read()
   if name.startswith('blobs/'):assert hashlib.sha256(b).hexdigest()==name.split('/')[-1]
   return b
  manifests=json.loads(read('manifest.json'));assert len(manifests)==1
  m=manifests[0];c=json.loads(read(m['Config']));assert c['architecture']==arch and c['os']=='linux'
  expected={'router','mihomo'}
  if gateway:expected.update(['usr/sbin/nft','sbin/ip'])
  found=set()
  for name in m['Layers']:
   import io
   with tarfile.open(fileobj=io.BytesIO(read(name))) as layer:
    for f in layer:
     if f.name in expected:
      b=layer.extractfile(f).read(20);assert b[:4]==b'\x7fELF' and int.from_bytes(b[18:20],'little')==machine
      found.add(f.name)
  assert found==expected
  print(arch,os.path.getsize(path),'bytes',found)
