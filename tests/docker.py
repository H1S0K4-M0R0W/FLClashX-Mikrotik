import http.cookiejar,urllib.request,urllib.error,json,os,secrets,socket,struct,subprocess,time,tempfile
def docker(*args):
    return subprocess.check_output(['docker',*args],text=True).strip()
image='flclashx-router:0.1.0-fcx4-amd64'
docker('load','-i','dist/flclashx-router-linux-amd64.tar')
cid=docker('run','-d','-v','/data','-p','127.0.0.1::8080','-p','127.0.0.1::7890','-p','127.0.0.1::1053','-p','127.0.0.1::1053/udp',image)
def port(name):return int(docker('port',cid,name).split(':')[-1])
def recv(s,n):
    b=b''
    while len(b)<n:
        part=s.recv(n-len(b));assert part;b+=part
    return b
try:
    def base():return 'http://127.0.0.1:'+str(port('8080'))
    url=base()
    client=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    def api(action,expected=200,**kw):
        req=urllib.request.Request(url+'/api',json.dumps(dict(Action=action,**kw)).encode(),{'X-Router':'1','Content-Type':'application/json'})
        try:r=client.open(req,timeout=30)
        except urllib.error.HTTPError as e:r=e
        v=json.load(r);assert r.status==expected,(action,r.status,v.get('error'));return v
    time.sleep(.5)
    assert api('session')['setup'];api('status',401)
    password=secrets.token_hex(16)
    with tempfile.TemporaryDirectory() as d:
        docker('cp',cid+':/data/setup-token',d+'/token')
        api('login',Password=password,Token=open(d+'/token').read())
    profile=dict(Name='native',Raw=open('configs/direct.yaml').read(),Override='hosts:\n  router.test: 192.0.2.45')
    api('save',Profile=profile)
    assert api('status')['running'];api('select',Name='Route',Value='DIRECT')
    api('save',400,Profile=dict(Name='broken',Raw='['))
    api('save',Profile=dict(profile,Name='two'));api('activate',Name='two');api('activate',Name='native')
    print('Setup, auth, invalid YAML, switch, select OK',flush=True)
    for socks in (False,True):
        with socket.create_connection(('127.0.0.1',port('7890')),timeout=6) as s:
            if socks:
                s.sendall(b'\x05\x01\x00');assert recv(s,2)==b'\x05\x00'
                s.sendall(b'\x05\x01\x00\x01'+socket.inet_aton('127.0.0.1')+struct.pack('!H',8080));assert recv(s,10)[1]==0
            s.sendall(b'GET '+(b'/' if socks else b'http://127.0.0.1:8080/')+b' HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nConnection: close\r\n\r\n')
            first=s.recv(1024);assert b'200 OK' in first,first[:100]
    print('HTTP and SOCKS5 OK',flush=True)
    query=bytes.fromhex('010201000001000000000000')+b'\x06router\x04test\0\0\x01\0\x01'
    for udp in (False,True):
        with socket.socket(type=socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as s:
            s.settimeout(6);s.connect(('127.0.0.1',port('1053/udp' if udp else '1053/tcp')))
            s.sendall(query if udp else struct.pack('!H',len(query))+query)
            response=s.recv(4096) if udp else recv(s,int.from_bytes(recv(s,2),'big'))
            assert socket.inet_aton('192.0.2.45') in response,response
    print('DNS TCP/UDP OK',flush=True)
    if os.getenv('NODE'):
        subprocess.run([os.environ['NODE'],'tests/e2e.cjs'],env=dict(os.environ,BASE_URL=url,TEST_PASSWORD=password),check=True)
    docker('stop','-t','10',cid);assert docker('inspect','-f','{{.State.ExitCode}}',cid)=='0'
    docker('start',cid);time.sleep(1);url=base();api('login',Password=password)
    assert api('status')['active']=='native' and api('status')['running']
    print('SIGTERM, restart, persistence OK')
    docker('stop','-t','10',cid)
    old=cid
    cid=docker('run','-d','--volumes-from',old,'-p','127.0.0.1::8080',image)
    try:
        time.sleep(1);url=base();api('login',Password=password)
        assert api('status')['active']=='native' and api('status')['running']
        backup=api('backup');api('delete',Name='two');api('restore',Backup=backup)
        assert 'two' in api('status')['profiles']
        print('Fresh container, persistent volume, restore OK')
    finally:docker('rm',old)
finally:docker('rm','-fv',cid)
