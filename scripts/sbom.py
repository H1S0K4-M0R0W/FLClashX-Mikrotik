"""Generate a module-level CycloneDX inventory from the actual ELF files."""
import io,json,tarfile,tempfile,subprocess,hashlib,pathlib
import sys
gateway="--gateway" in sys.argv
for arch in ['amd64','arm64']:
    components={}
    with tarfile.open('dist/flclashx-router-'+('gateway' if gateway else 'linux')+'-'+arch+'.tar') as image:
        for layer in json.load(image.extractfile('manifest.json'))[0]['Layers']:
            with tarfile.open(fileobj=io.BytesIO(image.extractfile(layer).read())) as tar:
                for f in tar:
                    if f.name=='lib/apk/db/installed':
                        for record in tar.extractfile(f).read().decode().split('\n\n'):
                            fields={x[0]:x[2:] for x in record.splitlines() if x.startswith(('P:','V:','L:'))}
                            if fields.get('P') and fields['P'] not in ['busybox','busybox-binsh','ncurses-terminfo-base']:
                                components['apk-'+fields['P']]=dict(type='library',name=fields['P'],version=fields['V'])
                    if f.name not in ['mihomo','router']:continue
                    b=tar.extractfile(f).read()
                    with tempfile.NamedTemporaryFile() as tmp:
                        tmp.write(b);tmp.flush()
                        lines=subprocess.check_output(['go','version','-m',tmp.name],text=True).splitlines()
                    components[f.name]=dict(type='application',name=f.name,version='1.19.35' if f.name=='mihomo' else '0.1.0-fcx4',hashes=[dict(alg='SHA-256',content=hashlib.sha256(b).hexdigest())])
                    for line in lines:
                        fields=line.split()
                        if len(fields)>=3 and fields[0] in ['dep','=>']:
                            name,version=fields[1:3]
                            components[name+version]=dict(type='library',name=name,version=version,purl='pkg:golang/'+name+'@'+version)
    assert 'router' in components and 'mihomo' in components
    pathlib.Path('dist/sbom-'+('gateway-' if gateway else '')+arch+'.json').write_text(json.dumps(dict(bomFormat='CycloneDX',specVersion='1.5',version=1,components=list(components.values())),indent=2))
    print(arch,len(components),'components')
