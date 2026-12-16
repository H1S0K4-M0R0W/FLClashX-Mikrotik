"""Smoke-test the ARM64 ELF files without binfmt registration or privileges."""
import tempfile,os,subprocess,tarfile,json,io,pathlib,urllib.request,time,socket,secrets
qemu=os.environ.get('QEMU','qemu-aarch64')
with tempfile.TemporaryDirectory() as td, tarfile.open('dist/flclashx-router-linux-arm64.tar') as image:
    root=pathlib.Path(td)
    for name in json.load(image.extractfile('manifest.json'))[0]['Layers']:
        with tarfile.open(fileobj=io.BytesIO(image.extractfile(name).read())) as layer:
            for f in layer:
                if f.name in ['router','mihomo']:
                    target=root/f.name
                    target.write_bytes(layer.extractfile(f).read());target.chmod(0o700)
    subprocess.run([qemu,root/'mihomo','-v'],check=True)
    subprocess.run([qemu,root/'mihomo','-t','-d',td,'-f',os.path.abspath('configs/direct.yaml')],check=True)
    with socket.socket() as s:
        s.bind(('127.0.0.1',0));addr='127.0.0.1:'+str(s.getsockname()[1])
    env=dict(os.environ,APP_DATA_DIR=td,APP_HTTP_ADDR=addr)
    p=subprocess.Popen([qemu,root/'router'],env=env)
    try:
        for i in range(100):
            if p.poll() is not None:raise RuntimeError('router exited')
            try:
                with urllib.request.urlopen('http://'+addr+'/',timeout=2) as r:assert b'FlClashX' in r.read()
                break
            except OSError:time.sleep(.1)
        else:raise RuntimeError('ARM64 WebUI timeout')
        req=urllib.request.Request('http://'+addr+'/api',b'{"Action":"session"}',{'X-Router':'1'})
        assert json.load(urllib.request.urlopen(req))['setup']
        assert len((root/'setup-token').read_bytes())==64
    finally:
        p.terminate();p.wait(timeout=12)
    assert p.returncode==0
    print('ARM64 QEMU WebUI, setup, SIGTERM, standalone Mihomo validation OK')
