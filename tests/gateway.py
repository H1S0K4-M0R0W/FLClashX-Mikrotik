"""Isolated rootless Docker network. No changes to host network or RouterOS."""
import json,subprocess,urllib.request,urllib.error,http.cookiejar,tempfile,secrets,time,os
def docker(*args):
    return subprocess.check_output(['docker',*args],text=True).strip()
image='flclashx-router:gateway-amd64'
docker('load','-i','dist/flclashx-router-gateway-amd64.tar')
net='fcx-test-'+secrets.token_hex(4)
ids=[]
def launch(*options):
    cid=docker('run','-d','--network',net,*options)
    ids.append(cid)
    return cid
def addr(cid):
    return docker('inspect','-f','{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}',cid)
docker('network','create',net)
try:
    with tempfile.TemporaryDirectory() as d:
        subprocess.run(['go','build','-buildvcs=false','-o',d+'/probe','tests/probe.go'],check=True,env=dict(os.environ,CGO_ENABLED='0'))
        gw=launch('--cap-add','NET_ADMIN','-p','127.0.0.1::9090','-e','APP_HTTP_ADDR=0.0.0.0:9090','-e','MIHOMO_CONTROLLER_ADDR=127.0.0.1:19090','-e','MIHOMO_TPROXY_INTERFACE=eth0','-e','MIHOMO_FASTEST_PROFILES=SUB1,SUB2','-e','MIHOMO_HEALTH_URL=https://127.0.0.1:1/check',image)
        import gzip
        with gzip.open('.cache/amd64.gz') as gz,open(d+'/mihomo','wb') as file:file.write(gz.read())
        os.chmod(d+'/mihomo',0o755)
        base='golang:1.26.4-alpine3.23'
        client=launch('--cap-add','NET_ADMIN',base,'sleep','180')
        server=launch(base,'sleep','180')
        for c in [client,server]:docker('cp',d+'/probe',c+':/probe')
        docker('exec','-d',server,'/probe')
        target,hop=addr(server),addr(gw)
        docker('exec',client,'ip','route','add',target+'/32','via',hop)
        url='http://'+docker('port',gw,'9090/tcp')+'/api'
        http=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        def api(action,**kw):
            req=urllib.request.Request(url,json.dumps(dict(Action=action,**kw)).encode(),{'X-Router':'1','Content-Type':'application/json'})
            try:return json.load(http.open(req,timeout=25))
            except urllib.error.HTTPError as ex:raise RuntimeError(json.load(ex)['error'])
        docker('cp',gw+':/data/setup-token',d+'/token')
        api('login',Token=open(d+'/token').read(),Password=secrets.token_hex(16))
        print(api('status')['diagnostics']['gateway'],flush=True)
        api('save',Profile=dict(Name='test',Raw="rules: ['MATCH,DIRECT']"))
        print(api('status')['diagnostics']['gateway'],flush=True)
        print(docker('exec',client,'/probe',target,hop))
        api('stop')
        blocked=subprocess.run(['docker','exec',client,'/probe',target,hop],capture_output=True,timeout=12)
        assert blocked.returncode!=0, 'gateway leaked traffic'
        api('start')
        print(docker('exec',client,'/probe',target,hop))
        # A separate, unpublished Mihomo SOCKS5 listener inside the lab.
        relay=launch(base,'sleep','180')
        with open(d+'/config.yaml','w') as f:
            f.write("allow-lan: true\nsocks-port: 1080\nrules: ['MATCH,DIRECT']\n")
        docker('cp',d+'/config.yaml',relay+':/tmp/config.yaml')
        docker('cp',d+'/mihomo',relay+':/tmp/mihomo')
        docker('exec','-d',relay,'/tmp/mihomo','-d','/tmp','-f','/tmp/config.yaml')
        time.sleep(.5)
        for name in ['SUB1','SUB2']:
            api('save',Profile=dict(Name=name,Raw='proxies: [{name: lab, type: socks5, server: '+addr(relay)+', port: 1080, udp: true}]'))
        api('activate',Name='SUB1')
        runtime=api('runtime',Name='SUB1')
        assert all(x in runtime for x in ['SUB1 · lab','SUB2 · lab','MATCH,FCX'])
        print('FASTEST relay',docker('exec',client,'/probe',target,addr(relay)))
        api('save',Profile=dict(Name='Demo-West',Raw='proxies: [{name: lab, type: socks5, server: '+addr(relay)+", port: 1080, udp: true}]\nrules: ['MATCH,DIRECT']"))
        api('activate',Name='Demo-West')
        print('auto relay',docker('exec',client,'/probe',target,addr(relay)))
        key=api('issue-diagnostics')['token']
        req=urllib.request.Request(url+'/v1/diagnostics',headers={'Authorization':'Bearer '+key})
        snapshot=json.load(urllib.request.urlopen(req,timeout=10))
        print(snapshot)
        assert snapshot['matchFCX'] and snapshot['automatic'] and snapshot['poolSize']==1
        assert all(snapshot['packets'][k]>0 for k in ('tcp','udp'))
        assert all(x not in json.dumps(snapshot) for x in (key,'Demo-West',addr(relay)))
        api('select',Name='FCX',Value='Demo-West · lab')
        assert not api('diagnostics')['automatic']
        api('select',Name='FCX',Value='FASTEST')
        assert api('diagnostics')['automatic']
        # Generate a QUIC Initial locally. Only the isolated lab receives this datagram.
        import socket
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
            sock.bind(('127.0.0.1',0))
            sock.settimeout(4)
            port=sock.getsockname()[1]
            with subprocess.Popen(['curl','-q','--noproxy','*','--http3-only','--resolve',f'discord.com:{port}:127.0.0.1','-s','--max-time','2',f'https://discord.com:{port}/']) as process:
                initial=sock.recv(4096)
                process.terminate()
            with open(d+'/initial','wb') as out:out.write(initial)
        docker('cp',d+'/initial',client+':/tmp/initial')
        docker('exec','-d',client,'/probe',target,'sniff')
        time.sleep(1)
        key=api('issue-routes')['token']
        req=urllib.request.Request(url+'/v1/diagnostics',headers={'Authorization':'Bearer '+key})
        detail=json.load(urllib.request.urlopen(req,timeout=10))
        print('Sniffer',detail.get('sniffing'),detail['services'],flush=True)
        assert detail['selected']==detail['fastest']=='Demo-West · lab'
        assert all(x not in json.dumps(detail) for x in (key,addr(relay),target,'www.youtube.com','gemini.google.com'))
        assert any(c['chain']==['FCX','FASTEST','Demo-West · lab'] for c in detail['connectionRoutes'])
        for label,proto in [('YouTube','tcp'),('Gemini','tcp'),('Discord','udp')]:
            assert detail['services'][label][proto]>0 and 'Demo-West · lab' in detail['services'][label]['routes']
        api('revoke-diagnostics')
        print('Manual / FASTEST OK')
finally:
    for cid in ids:docker('rm','-f',cid)
    docker('network','rm',net)
