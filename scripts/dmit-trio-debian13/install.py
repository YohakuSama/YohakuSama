#!/usr/bin/env python3
"""Debian 13: replace known Yohaku proxy deployments with Mihomo v1.19.35.
Run only from independent SSH or provider console. No old config backup.
"""
import argparse, base64, copy, fcntl, gzip, hashlib, ipaddress, json, os
import pathlib, platform, pwd, re, secrets, shutil, socket, struct, subprocess
import tempfile, time, urllib.request, uuid
from contextlib import contextmanager

P = pathlib.Path
VERSION = 'v1.19.35'
BASE = P('/opt/dmit-trio')
PROFILE = P('/root/dmit-trio-client.yaml')
UNIT = 'dmit-trio.service'
USER = 'dmit-trio-svc'
MIERU_PORT = 443
SS_PORT = 34444
TUIC_PORT = 443
PORTS = ((MIERU_PORT, 'tcp'), (SS_PORT, 'tcp'), (SS_PORT, 'udp'), (TUIC_PORT, 'udp'))
OLD = ('yohaku-anytls-lab.service', 'yohaku-shadowquic-lab.service',
       'mihomo-pq.service', 'yohaku-proxy.service', 'x-ui.service', UNIT,
       'yohaku-rust-lab-egress.service', 'mihomo-pq-egress.service',
       'x-ui-private-firewall.service')
OLD_TABLES = ('yohaku_rust_lab', 'mihomo_pq', 'yohaku_proxy', 'x_ui_private', 'dmit_trio')
OLD_PATHS = tuple(map(P, (
    '/opt/yohaku-rust-lab', '/etc/mihomo-pq', '/var/lib/mihomo-pq',
    '/usr/local/libexec/mihomo-pq', '/etc/yohaku-proxy', '/usr/local/lib/yohaku-proxy',
    '/usr/local/x-ui', '/etc/x-ui', '/etc/x-ui-private.nft', '/etc/x-ui-private.nftables-original',
    '/root/mihomo-pq-client.yaml', '/root/mihomo-pq-lab-client.yaml', '/root/mihomo-pq-office-client.yaml',
    '/etc/letsencrypt/renewal-hooks/deploy/mihomo-pq',
    '/etc/letsencrypt/renewal-hooks/deploy/80-yohaku-proxy',
    '/etc/letsencrypt/renewal-hooks/deploy/90-x-ui-private',
    str(BASE), str(PROFILE), '/var/lib/dmit-trio', '/var/lib/private/dmit-trio')))
BLOCK4 = ('0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16',
          '172.16.0.0/12','192.0.0.0/24','192.168.0.0/16','198.18.0.0/15','224.0.0.0/3')
BLOCK6 = ('::/128','::1/128','::ffff:0:0/96','fc00::/7','fe80::/10','ff00::/8')
PROXY = re.compile(r'(?i)(mihomo|clash|sing-box|singbox|xray|v2ray|hysteria|tuic|mieru|anytls|shadowquic|ssserver|ss-server|naive|yohaku-proxy|x-ui|dmit-trio)')


def run(*args, check=True, **kwargs):
    return subprocess.run([str(x) for x in args], check=check, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kwargs)


def out(*args):
    return run(*args).stdout.strip()


def put(path, data, mode=0o600):
    path = P(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, 'w') as f:
        f.write(data)


def dump(path, obj):
    put(path, json.dumps(obj, indent=2) + '\n')


def remove(path):
    if path.parent.resolve() != path.parent:
        raise RuntimeError('Refusing symlink parent: ' + str(path))
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.is_dir():
        for line in P('/proc/self/mountinfo').read_text().splitlines():
            mount = P(line.split()[4].replace('\\040', ' '))
            if mount == path or mount.is_relative_to(path):
                raise RuntimeError('Mount point in old path: ' + str(path))
        shutil.rmtree(path)


def fetch(url):
    req = urllib.request.Request(url, headers={'User-Agent': 'Yohaku-DMIT-installer'})
    with urllib.request.urlopen(req, timeout=90) as response:
        return response.read(150 * 1024 * 1024 + 1)


def download_core(stage):
    arch = {'x86_64':'amd64-v1', 'aarch64':'arm64'}.get(platform.machine())
    if not arch:
        raise RuntimeError('Supported architectures: amd64, arm64')
    api = 'https://api.github.com/repos/MetaCubeX/mihomo/releases/tags/' + VERSION
    release = json.loads(fetch(api))
    if release['tag_name'] != VERSION or release['prerelease'] or release['draft']:
        raise RuntimeError('Unexpected release metadata')
    name = f'mihomo-linux-{arch}-{VERSION}.gz'
    asset = next(a for a in release['assets'] if a['name'] == name)
    url = f'https://github.com/MetaCubeX/mihomo/releases/download/{VERSION}/{name}'
    pinned = {'amd64-v1':'9380a643f794c115f4ac25ee6a78267e88992290222dea2b3e3523ae5e622ccb',
              'arm64':'c905e5b269be631c0b0335ea23e26693d168f01ffc6bedcd818f6e7fa86fcf94'}[arch]
    if asset['browser_download_url'] != url or asset.get('digest') != 'sha256:' + pinned:
        raise RuntimeError('Release URL or digest missing')
    data = fetch(url)
    if len(data) != asset['size'] or 'sha256:' + hashlib.sha256(data).hexdigest() != asset['digest']:
        raise RuntimeError('Release checksum mismatch')
    binary = stage / 'mihomo'
    binary.write_bytes(gzip.decompress(data))
    binary.chmod(0o755)
    if VERSION not in out(binary, '-v'):
        raise RuntimeError('Unexpected Mihomo version')
    return binary


def certificates(stage, domain):
    inner, outer = 'tuic.' + domain, 'ech.' + domain
    def ssl(*args):
        return run('openssl', *args, cwd=stage).stdout
    ssl('req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes','-days','365',
        '-subj','/CN='+inner,'-addext','subjectAltName=DNS:'+inner,'-addext','basicConstraints=critical,CA:FALSE',
        '-addext','extendedKeyUsage=serverAuth','-keyout','server.key','-out','server.crt')
    ssl('req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes','-days','365',
        '-subj','/CN=DMIT Client CA','-addext','basicConstraints=critical,CA:TRUE,pathlen:0',
        '-addext','keyUsage=critical,keyCertSign,cRLSign','-keyout','ca.key','-out','ca.crt')
    ssl('req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes',
        '-subj','/CN=DMIT Client','-keyout','client.key','-out','client.csr')
    put(stage/'client.ext','basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n')
    ssl('x509','-req','-in','client.csr','-CA','ca.crt','-CAkey','ca.key','-CAcreateserial',
        '-days','365','-extfile','client.ext','-out','client.crt')
    ssl('verify','-purpose','sslclient','-CAfile','ca.crt','client.crt')
    ssl('verify','-purpose','sslserver','-verify_hostname',inner,'-CAfile','server.crt','server.crt')
    for name in ('ca.key','ca.srl','client.csr','client.ext'):
        (stage/name).unlink()
    return inner, outer, ssl('x509','-in','server.crt','-noout','-fingerprint','-sha256').strip().split('=',1)[1]


def configs(stage, ip, inner, fingerprint, ech, traffic):
    key = re.search(r'-----BEGIN ECH KEYS-----[\s\S]+?-----END ECH KEYS-----', ech)
    config = re.search(r'(?m)^\s*Config:\s*([A-Za-z0-9+/=]+)\s*$', ech)
    if not key or not config:
        raise RuntimeError('Invalid ECH generator output')
    base64.b64decode(config[1], validate=True)
    mp, sp, tp, uid = secrets.token_urlsafe(32), base64.b64encode(secrets.token_bytes(32)).decode(), secrets.token_urlsafe(32), str(uuid.uuid4())
    read = lambda name: (stage/name).read_text()
    a = dict(name='mieru', type='mieru', listen='0.0.0.0', port=MIERU_PORT, transport='TCP', users={'owner':mp}, **{'user-hint-is-mandatory':True})
    b = dict(name='ss2022', type='shadowsocks', listen='0.0.0.0', port=SS_PORT, cipher='2022-blake3-aes-256-gcm', password=sp, udp=True)
    c = dict(name='tuic', type='tuic', listen='0.0.0.0', port=TUIC_PORT, users={uid:tp}, certificate=read('server.crt'), alpn=['h3'], **{'private-key':read('server.key'),'client-auth-type':'require-and-verify','client-auth-cert':read('ca.crt'),'ech-key':key[0]+'\n','congestion-controller':'bbr','bbr-profile':'standard','authentication-timeout':5000})
    rules = ['IP-CIDR,'+x+',REJECT' for x in (*BLOCK4,ip+'/32')] + ['IP-CIDR6,'+x+',REJECT' for x in BLOCK6] + ['MATCH,DIRECT']
    server = {'mode':'rule','ipv6':False,'allow-lan':False,'log-level':'warning','listeners':[a,b,c],'rules':rules}
    common = {'server':ip,'udp':True,'ip-version':'ipv4'}
    m = dict(name='Mieru-TCP',type='mieru',port=MIERU_PORT,transport='TCP',username='owner',password=mp,multiplexing='MULTIPLEXING_LOW',**common,**{'handshake-mode':'HANDSHAKE_STANDARD'})
    if traffic:
        a['traffic-pattern'] = m['traffic-pattern'] = traffic
    s = dict(name='SS2022',type='ss',port=SS_PORT,cipher=b['cipher'],password=sp,**common,**{'udp-over-tcp':False})
    t = dict(name='TUIC-v5',type='tuic',port=TUIC_PORT,uuid=uid,password=tp,sni=inner,alpn=['h3'],certificate=read('client.crt'),fingerprint=fingerprint,**common,**{'private-key':read('client.key'),'skip-cert-verify':False,'reduce-rtt':False,'fast-open':False,'udp-relay-mode':'native','congestion-controller':'bbr','bbr-profile':'standard','ech-opts':{'enable':True,'config':config[1]}})
    client = {'mixed-port':7890,'allow-lan':False,'bind-address':'127.0.0.1','ipv6':False,'mode':'rule','log-level':'warning','proxies':[m,s,t],'proxy-groups':[{'name':'DMIT','type':'select','proxies':[m['name'],s['name'],t['name']]}],'rules':['MATCH,DMIT']}
    return server, client


def free_port(kind=socket.SOCK_STREAM, dual=False):
    with socket.socket(socket.AF_INET,kind) as s:
        s.bind(('127.0.0.1',0))
        port=s.getsockname()[1]
        if dual:
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as u:
                u.bind(('127.0.0.1',port))
        return port


@contextmanager
def process(binary, work, config):
    work.mkdir(mode=0o700)
    log = work/'log'
    with log.open('wb') as f:
        p = subprocess.Popen([str(binary),'-d',str(work),'-f',str(config)],stdout=f,stderr=subprocess.STDOUT)
        try:
            time.sleep(2)
            if p.poll() is not None:
                raise RuntimeError('Temporary Mihomo failed: '+log.read_text(errors='replace')[-1500:])
            yield p
        finally:
            if p.poll() is None:
                p.terminate()
                try: p.wait(timeout=5)
                except subprocess.TimeoutExpired: p.kill(); p.wait()


def recv_exact(s, n):
    data = b''
    while len(data) < n:
        part = s.recv(n-len(data))
        if not part: raise RuntimeError('SOCKS disconnected')
        data += part
    return data


def udp_probe(port):
    # SOCKS5 UDP associate and a DNS query with a random transaction ID.
    with socket.create_connection(('127.0.0.1',port),timeout=8) as c, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as u:
        u.settimeout(8); c.sendall(b'\x05\x01\x00')
        assert recv_exact(c,2) == b'\x05\x00'
        c.sendall(b'\x05\x03\x00\x01'+b'\x00'*6)
        h = recv_exact(c,4); assert h[:3] == b'\x05\x00\x00' and h[3] == 1
        host = socket.inet_ntoa(recv_exact(c,4)); p = struct.unpack('!H',recv_exact(c,2))[0]
        assert host in ('127.0.0.1','0.0.0.0') and p
        tid = secrets.token_bytes(2)
        dns = tid+b'\x01\x00\x00\x01'+b'\x00'*6+b'\x07example\x03com\x00\x00\x01\x00\x01'
        u.sendto(b'\x00\x00\x00\x01'+socket.inet_aton('1.1.1.1')+b'\x00\x35'+dns,('127.0.0.1',p))
        response, _ = u.recvfrom(4096)
        assert response[:10] == b'\x00\x00\x00\x01'+socket.inet_aton('1.1.1.1')+b'\x00\x35'
        assert response[10:12] == tid and response[12] & 128 and response[13] & 15 == 0 and len(response)>22


def smoke(stage, binary, server, client, loopback=True):
    server, client = copy.deepcopy(server), copy.deepcopy(client)
    if loopback:
        ports = [free_port(), free_port(dual=True), free_port(socket.SOCK_DGRAM)]
        if len(set(ports)) != 3: raise RuntimeError('Temporary port collision; retry')
        for listener, proxy, port in zip(server['listeners'],client['proxies'],ports):
            listener.update(listen='127.0.0.1',port=port)
            proxy.update(server='127.0.0.1',port=port)
    else:
        for proxy in client['proxies']: proxy['server']='127.0.0.1'
    prefix = 'stage' if loopback else 'live'
    sf = stage/(prefix+'-server.json'); dump(sf,server)
    @contextmanager
    def running():
        if loopback:
            with process(binary,stage/'server-run',sf): yield
        else: yield
    with running():
        for i, node in enumerate(client['proxies']):
            port = free_port()
            test = dict(client,proxies=[node],**{'mixed-port':port,'proxy-groups':[],'rules':['MATCH,'+node['name']]})
            cf = stage/f'{prefix}-client-{i}.json'; dump(cf,test)
            with process(binary,stage/f'{prefix}-run-{i}',cf):
                run('curl','--silent','--show-error','--fail','--max-time','20','--noproxy','',
                    '--proxy',f'socks5h://127.0.0.1:{port}','https://www.cloudflare.com/cdn-cgi/trace')
                udp_probe(port)
            print(node['name'],prefix,'TCP + UDP OK',flush=True)
            if loopback:
                variants=[dict(node,password=(base64.b64encode(secrets.token_bytes(32)).decode() if node['type']=='ss' else secrets.token_urlsafe(32)))]
                if node['type']=='tuic':
                    no_cert=dict(node); no_cert.pop('certificate'); no_cert.pop('private-key'); variants.append(no_cert)
                for j,bad in enumerate(variants):
                    bp=free_port(); cfg=dict(test,proxies=[bad],**{'mixed-port':bp})
                    bc=stage/f'bad-{i}-{j}.json'; dump(bc,cfg)
                    with process(binary,stage/f'bad-run-{i}-{j}',bc):
                        res=run('curl','--silent','--fail','--max-time','10','--noproxy','', '--proxy',f'socks5h://127.0.0.1:{bp}','https://www.cloudflare.com/cdn-cgi/trace',check=False)
                        if res.returncode==0: raise RuntimeError('Invalid credentials accepted: '+node['name'])
                    print(node['name'],'negative authentication test OK',flush=True)


def active_units():
    return {line.split()[0] for line in out('systemctl','list-units','--type=service','--state=active,activating,reloading','--no-legend','--plain','--no-pager').splitlines() if line.split()}


def check_unknown():
    unknown = sorted(u for u in active_units() if PROXY.search(u) and u not in OLD)
    if unknown: raise RuntimeError('Unrecognized active proxy units; stop separately: '+', '.join(unknown))
    for line in out('ss','-H','-lntup').splitlines():
        if not PROXY.search(line): continue
        for pid in re.findall(r'pid=(\d+)',line):
            cg = P('/proc')/pid/'cgroup'
            if cg.exists() and not any('/'+u in cg.read_text() for u in OLD):
                raise RuntimeError('Unmanaged proxy listener: '+line)


def port_listeners(port, proto):
    return [line for line in out('ss','-H','-lntup','sport','=',':'+str(port)).splitlines()
            if line.split() and line.split()[0] == proto]


def check_target_ports():
    for port, proto in PORTS:
        for line in port_listeners(port, proto):
            pids=re.findall(r'pid=(\d+)',line)
            if not pids: raise RuntimeError('Unidentified owner of target port: '+line)
            for pid in pids:
                cg=P('/proc')/pid/'cgroup'
                if not cg.exists() or not any('/'+u in cg.read_text() for u in OLD):
                    raise RuntimeError('Unrelated service uses target port: '+line)


def firewall_cleanup(stage):
    path = P('/etc/nftables.conf')
    if not path.exists(): return None
    text = path.read_text()
    clean = text.replace('include "/etc/yohaku-proxy/current/egress.nft" # yohaku-proxy\n','').replace('\n# Private 3x-ui managed firewall\ninclude "/etc/x-ui-private.nft"\n','\n')
    if any(x in clean for x in ('/etc/yohaku-proxy/','/etc/x-ui-private.nft','/etc/mihomo-pq/','/opt/yohaku-rust-lab/')):
        raise RuntimeError('Unrecognized old firewall include; inspect /etc/nftables.conf')
    if clean == text: return None
    if path.is_symlink(): raise RuntimeError('Refusing symlink nftables.conf')
    candidate = stage/'nftables.conf'; put(candidate,clean)
    run('nft','-c','-f',candidate)
    return clean, path.stat().st_mode & 0o777


def retire(fw):
    for u in OLD:
        state = out('systemctl','show','-p','LoadState','--value',u)
        if state not in ('not-found',''):
            run('systemctl','stop',u)
            if state!='masked': run('systemctl','disable',u)
        if out('systemctl','show','-p','ActiveState','--value',u) not in ('inactive','failed',''):
            raise RuntimeError('Old unit still active: '+u)
    if fw:
        data, mode = fw
        fd, name = tempfile.mkstemp(prefix='.dmit-nft-',dir='/etc')
        with os.fdopen(fd,'w') as f: f.write(data)
        os.chmod(name,mode); os.replace(name,'/etc/nftables.conf')
    for table in OLD_TABLES:
        run('nft','destroy','table','inet',table)
    for u in OLD:
        remove(P('/etc/systemd/system')/u)
        remove(P('/etc/systemd/system')/(u+'.d'))
    run('systemctl','daemon-reload')
    for u in OLD:
        if u != UNIT and out('systemctl','show','-p','LoadState','--value',u) != 'not-found':
            run('systemctl','mask',u)
    for path in OLD_PATHS: remove(path)
    check_unknown()
    if active_units().intersection(OLD): raise RuntimeError('Old service remains active')
    for port, proto in PORTS:
        if port_listeners(port, proto):
            raise RuntimeError(f'Port still occupied: {proto}/{port}')


def guard(stage, uid, ip):
    v4=', '.join((*BLOCK4,ip+'/32')); v6=', '.join(BLOCK6)
    data = f'''destroy table inet dmit_trio
table inet dmit_trio {{
 chain output {{
  type filter hook output priority 0; policy accept;
  meta skuid {uid} ct state established,related accept
  meta skuid {uid} ip daddr 127.0.0.0/8 udp dport 53 accept
  meta skuid {uid} ip daddr 127.0.0.0/8 tcp dport 53 accept
  meta skuid {uid} fib daddr type local reject
  meta skuid {uid} ip daddr {{ {v4} }} reject
  meta skuid {uid} ip6 daddr {{ {v6} }} reject
 }}
}}
'''
    put(stage/'egress.nft',data)
    run('nft','-c','-f',stage/'egress.nft')


def install(args):
    if os.geteuid()!=0: raise RuntimeError('Run as root')
    os.umask(0o077)
    if not re.search(r'(?m)^ID=debian$',P('/etc/os-release').read_text()) or not re.search(r'(?m)^VERSION_ID="?13"?$',P('/etc/os-release').read_text()):
        raise RuntimeError('Debian 13 only')
    if not __debug__: raise RuntimeError('Do not run Python with assertions disabled')
    ip = str(ipaddress.IPv4Address(args.ip))
    if not ipaddress.IPv4Address(ip).is_global: raise RuntimeError('Use the public VPS IPv4')
    domain = args.domain.lower().rstrip('.')
    if len(domain)>200 or not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}',domain): raise RuntimeError('Specify your own domain')
    if args.traffic_pattern: base64.b64decode(args.traffic_pattern,validate=True)
    for cmd in ('openssl','curl','nft','ss','systemctl','useradd'):
        if not shutil.which(cmd): raise RuntimeError('Missing '+cmd)
    lock = open('/run/lock/dmit-trio-install.lock','w'); fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    check_unknown(); check_target_ports()
    with tempfile.TemporaryDirectory(prefix='.dmit-preflight-',dir='/opt') as temp:
        stage=P(temp); binary=download_core(stage)
        inner,outer,fp=certificates(stage,domain)
        server,client=configs(stage,ip,inner,fp,out(binary,'generate','ech-keypair',outer),args.traffic_pattern)
        dump(stage/'server.yaml',server); dump(stage/'client.yaml',client)
        for side in ('server','client'):
            work=stage/(side+'-check'); work.mkdir()
            run(binary,'-t','-d',work,'-f',stage/(side+'.yaml'))
        fw=firewall_cleanup(stage)
        if not any(p.pw_name==USER for p in pwd.getpwall()):
            run('useradd','--system','--user-group','--no-create-home','--shell','/usr/sbin/nologin',USER)
        uid=pwd.getpwnam(USER).pw_uid
        if uid==0: raise RuntimeError('Unsafe service UID')
        guard(stage,uid,ip)
        smoke(stage,binary,server,client)
        check_unknown(); check_target_ports()
        print('Preflight passed. Retiring exact old deployment names and files.',flush=True)
        retire(fw)
        BASE.mkdir(mode=0o755); BASE.chmod(0o755)
        for name in ('mihomo','server.yaml','egress.nft'):
            shutil.copy2(stage/name,BASE/name)
        put(PROFILE,(stage/'client.yaml').read_text())
        unit = '''[Unit]
Description=DMIT three-protocol proxy
After=network-online.target nftables.service
Wants=network-online.target
PartOf=nftables.service
ReloadPropagatedFrom=nftables.service
[Service]
Type=simple
User=dmit-trio-svc
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
StateDirectory=dmit-trio
StateDirectoryMode=0700
LoadCredential=server.yaml:/opt/dmit-trio/server.yaml
ExecStartPre=+/usr/sbin/nft -f /opt/dmit-trio/egress.nft
ExecReload=+/usr/sbin/nft -f /opt/dmit-trio/egress.nft
ExecStart=/opt/dmit-trio/mihomo -d /var/lib/dmit-trio -f %d/server.yaml
ExecStopPost=+/usr/sbin/nft destroy table inet dmit_trio
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
[Install]
WantedBy=multi-user.target
'''
        put(P('/etc/systemd/system')/UNIT,unit,0o644)
        run('systemctl','daemon-reload')
        try:
            run('systemctl','start',UNIT); time.sleep(3); run('systemctl','is-active','--quiet',UNIT)
            run('nft','list','table','inet','dmit_trio')
            pid=out('systemctl','show','-p','MainPID','--value',UNIT)
            for port, proto in PORTS:
                if not any(re.search(r'pid='+pid+r'[,)]',line) for line in port_listeners(port, proto)):
                    raise RuntimeError(f'New listener missing: {proto}/{port}')
            smoke(stage,binary,server,client,loopback=False)
            run('systemctl','enable',UNIT)
        except Exception:
            run('systemctl','stop',UNIT,check=False)
            raise
    print('Deployment successful:',PROFILE,flush=True)
    print(f'Inbound: {MIERU_PORT}/TCP, {SS_PORT}/TCP+UDP, {TUIC_PORT}/UDP; existing ingress firewall unchanged.')
    print('Kernel TCP congestion control:',P('/proc/sys/net/ipv4/tcp_congestion_control').read_text().strip())
    print(out('ss','-lntup'))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('ip'); p.add_argument('domain'); p.add_argument('--traffic-pattern',default='')
    try: install(p.parse_args())
    except subprocess.CalledProcessError as e:
        raise SystemExit('Command failed: '+str(e.cmd[0])+'\n'+(e.stderr or '')[-2000:])
    except Exception as e: raise SystemExit('Deployment stopped: '+str(e))
