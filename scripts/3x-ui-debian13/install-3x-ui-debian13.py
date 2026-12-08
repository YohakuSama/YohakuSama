#!/usr/bin/env python3
"""Private 3x-ui deployment for a clean Debian 13 host.
Pinned to MHSanaei/3x-ui v3.12.0 / Xray-core v26.11.9.
No remote shell scripts, public admin panel, or public subscription endpoint.
Installer revision 1.1.2. Source-reviewed; no completed end-to-end test is claimed.
"""
import argparse
import base64
import fcntl
import hashlib
import http.cookiejar
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import socket
import ssl
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
import traceback
import urllib.parse
import urllib.request
import uuid

VERSION = 'v3.12.0'
XRAY_VERSION = '26.11.9'
ASSETS = {
    'x86_64': ('amd64', '1ec662ba9339c97e827e8f6ddf6f3487421203dc95151bb587f68399416bafd2'),
    'aarch64': ('arm64', '0c86dbb958849a92f0c80203267b74055cb1783066fba5570784ab30b82d10c3'),
}
APP = Path('/usr/local/x-ui')
DB_DIR = Path('/etc/x-ui')
DB = DB_DIR / 'x-ui.db'
RESULT = Path('/root/3x-ui-private')
LOG = Path('/root/3x-ui-install.log')
UNIT = Path('/etc/systemd/system/x-ui.service')
FW_UNIT = Path('/etc/systemd/system/x-ui-private-firewall.service')
FW_FILE = Path('/etc/x-ui-private.nft')
NFT_CONFIG = Path('/etc/nftables.conf')
NFT_BACKUP = Path('/etc/x-ui-private.nftables-original')
NFT_INCLUDE = '\n# Private 3x-ui managed firewall\ninclude "/etc/x-ui-private.nft"\n'
SYSCTL = Path('/etc/sysctl.d/90-x-ui-private.conf')
RENEW = Path('/etc/letsencrypt/renewal-hooks/deploy/90-x-ui-private')
CERT_NAME = '3x-ui-private'
CERT = Path('/etc/letsencrypt/live') / CERT_NAME
PANEL_PORT = 2053
AWG_PORT = 51820
FW_TABLE = 'x_ui_private'
ENV = {k:v for k,v in os.environ.items() if not k.startswith('XUI_') and k.lower() not in ('http_proxy','https_proxy','all_proxy')}
ENV['DEBIAN_FRONTEND'] = 'noninteractive'
ENV['LC_ALL'] = 'C'
ENV['XUI_DB_FOLDER'] = str(DB_DIR)
ENV['XUI_BIN_FOLDER'] = str(APP / 'bin')
BLOCK = [
    '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
    '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24',
    '192.168.0.0/16', '192.88.99.0/24', '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24',
    # Xray normalizes IPv4-mapped IPv6 to IPv4 before CIDR parsing/matching.
    # IPv4 deny ranges therefore cover those addresses; a mapped /96 is invalid.
    '224.0.0.0/4', '240.0.0.0/4', '::/96',
    '64:ff9b::/96', '64:ff9b:1::/48', '100::/64', '2001::/23', '2001:db8::/32',
    '2002::/16', '3fff::/20', '5f00::/16', 'fc00::/7', 'fe80::/10', 'fec0::/10', 'ff00::/8',
]

class InstallError(Exception):
    pass


def say(message):
    print('[3x-ui-private] ' + message, flush=True)


def run(*argv, capture=False, quiet=False, check=True, timeout=180, input_text=None, cwd=None, diagnostic=False):
    # Command arguments may contain credentials. Never log full argv or secret output.
    try:
        p = subprocess.run([str(a) for a in argv], input=input_text, text=True, encoding='utf-8', errors='replace',
                           stdout=subprocess.PIPE if capture or quiet else None,
                           stderr=subprocess.PIPE if capture or quiet else None,
                           timeout=timeout, cwd=cwd, env=ENV, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise InstallError(f'{Path(str(argv[0])).name}: {type(exc).__name__}') from None
    if check and p.returncode:
        if diagnostic:
            # Explicit opt-in for the pre-client, credential-free template test.
            with LOG.open('a') as f:
                f.write(((p.stdout or '') + '\n' + (p.stderr or ''))[-8000:] + '\n')
        elif not quiet and capture and p.stderr:
            # Only use capture on commands that do not carry credentials.
            with LOG.open('a') as f:
                f.write(p.stderr[-4000:] + '\n')
        raise InstallError(f'{Path(str(argv[0])).name} failed (exit {p.returncode})')
    return p.stdout if capture else p.returncode


def put(path, text, mode=0o600):
    path = Path(path)
    fd, name = tempfile.mkstemp(prefix='.'+path.name+'.', dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as f:
            os.fchmod(f.fileno(), mode)
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def json_text(obj):
    return json.dumps(obj, ensure_ascii=False, indent=2) + '\n'


def addresses():
    entries = json.loads(run('ip', '-j', 'address', 'show', capture=True))
    return {ipaddress.ip_address(a['local']) for e in entries for a in e.get('addr_info', []) if 'local' in a}


def domain_addresses(domain, local):
    try:
        resolved = {ipaddress.ip_address(a[4][0]) for a in socket.getaddrinfo(domain, None, type=socket.SOCK_STREAM)}
    except socket.gaierror:
        raise InstallError('DNS hostname could not be resolved.') from None
    if not resolved or not any(x.version == 4 and x.is_global for x in resolved):
        raise InstallError('Domain needs a public IPv4 A record.')
    if not all(x in local and x.is_global for x in resolved):
        raise InstallError('Every A/AAAA record must point directly to this VPS (no CDN/proxy).')
    return resolved


def check_platform(args):
    if os.geteuid() != 0:
        raise InstallError('Run as root.')
    osr = platform.freedesktop_os_release()
    if osr.get('ID') != 'debian' or osr.get('VERSION_ID') != '13':
        raise InstallError('This script is for Debian 13 only.')
    if Path('/proc/1/comm').read_text().strip() != 'systemd':
        raise InstallError('A normal systemd VPS is required.')
    if platform.machine() not in ASSETS:
        raise InstallError('Only amd64 and arm64 are supported.')
    if not re.fullmatch(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', args.domain):
        raise InstallError('Use a valid public DNS hostname.')
    if not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', args.email):
        raise InstallError('Use a valid ACME contact email.')
    if not 0 <= args.ssh_port <= 65535:
        raise InstallError('SSH port must be between 0 and 65535.')
    if args.ssh_port in (80, 443, PANEL_PORT, AWG_PORT, 2096, 62789, 11111):
        raise InstallError('SSH port conflicts with the deployment.')
    for path in (APP, DB_DIR, RESULT, UNIT, FW_UNIT, FW_FILE, NFT_BACKUP, SYSCTL, RENEW, Path('/etc/default/x-ui')):
        if path.exists() or path.is_symlink():
            raise InstallError(f'Existing {path}; refusing to overwrite it.')
    if run('systemctl', 'cat', 'x-ui.service', quiet=True, check=False) == 0:
        raise InstallError('An x-ui service already exists.')


def listeners(with_pids=False):
    # ss combined TCP/UDP format: Netid State Recv-Q Send-Q Local:Port Peer:Port
    lines = run('ss', '-H', '-lntup' if with_pids else '-lntu', capture=True).splitlines()
    result = []
    for l in lines:
        fields = l.split()
        if len(fields) < 6 or ':' not in fields[4]:
            continue
        addr, port = fields[4].rsplit(':', 1)
        if port.isdigit():
            record = (fields[0], addr.strip('[]'), int(port))
            if with_pids:
                record += (tuple(int(x) for x in re.findall(r'\bpid=(\d+)', l)),)
            result.append(record)
    return result


def check_ports(ssh_port):
    needed = {('tcp', 80), ('tcp', 443), ('udp', 443), ('udp', AWG_PORT),
              ('tcp', PANEL_PORT), ('tcp', 2096), ('tcp', 62789), ('tcp', 11111)}
    for proto, addr, port in listeners():
        if (proto, port) in needed:
            raise InstallError(f'Port already in use: {proto}/{port} ({addr}).')
    # Preserve configured SSH access; stop rather than silently closing a custom SSH listener.
    out = run('ss', '-H', '-ltnp', capture=True)
    for line in out.splitlines():
        if 'sshd' not in line:
            continue
        fields = line.split()
        # -ltnp without -u omits the Netid column.
        pos = next((x for x in fields if re.search(r':\d+$', x)), '')
        if pos and int(pos.rsplit(':',1)[-1]) != ssh_port:
            raise InstallError('Detected a different SSH port; set --ssh-port explicitly.')


def firewall_text(ssh_port, open_proxy):
    tcp_ports = [80] + ([ssh_port] if ssh_port else []) + ([443] if open_proxy else [])
    tcp_set = ', '.join(map(str, sorted(set(tcp_ports))))
    udp_rule = f'        udp dport {{ 443, {AWG_PORT} }} accept\n' if open_proxy else ''
    return f'''destroy table inet {FW_TABLE}
table inet {FW_TABLE} {{
    chain input {{
        type filter hook input priority -10; policy accept;
        iifname "lo" accept
        ct state invalid drop
        ct state established,related accept
        meta l4proto {{ icmp, ipv6-icmp }} accept
        udp sport 67 udp dport 68 accept
        udp sport 547 udp dport 546 accept
        tcp dport {{ {tcp_set} }} accept
{udp_rule}        counter drop
    }}
}}
'''


def install_firewall(args, open_proxy):
    put(FW_FILE, firewall_text(args.ssh_port, open_proxy))
    run('nft', '-c', '-f', FW_FILE)
    run('nft', '-f', FW_FILE)


def prepare_nft_persistence():
    # nftables.service reloads its entire ruleset. An independent oneshot alone
    # does not survive such a reload. Include our owned table in the existing
    # configuration instead of replacing the host firewall or flushing it.
    if not NFT_CONFIG.is_file() or NFT_CONFIG.is_symlink():
        raise InstallError('Expected a regular Debian /etc/nftables.conf.')
    original = NFT_CONFIG.read_text()
    if str(FW_FILE) in original:
        raise InstallError('An existing managed firewall include was found.')
    put(NFT_BACKUP, original)
    mode = NFT_CONFIG.stat().st_mode & 0o777
    put(NFT_CONFIG, original + NFT_INCLUDE, mode)
    run('nft', '-c', '-f', NFT_CONFIG)
    run('systemctl', 'enable', '--now', 'nftables.service')


def restore_nft_persistence():
    if not NFT_BACKUP.is_file():
        return
    original = NFT_BACKUP.read_text()
    current = NFT_CONFIG.read_text()
    if current == original + NFT_INCLUDE:
        put(NFT_CONFIG, original, NFT_CONFIG.stat().st_mode & 0o777)
    elif current != original:
        # Preserve concurrent administrator edits. Remove only the exact block
        # that this installer appended, otherwise retain recovery files.
        if current.count(NFT_INCLUDE) != 1:
            raise InstallError('nftables.conf changed; manual recovery required.')
        put(NFT_CONFIG, current.replace(NFT_INCLUDE, '', 1), NFT_CONFIG.stat().st_mode & 0o777)
    NFT_BACKUP.unlink()


def valid_certificate(domain):
    if not all((CERT / n).is_file() for n in ('fullchain.pem', 'privkey.pem', 'cert.pem', 'chain.pem')):
        return False
    return run('openssl','x509','-in',CERT/'cert.pem','-noout','-checkend','86400',quiet=True,check=False)==0 and run('openssl','verify','-CAfile','/etc/ssl/certs/ca-certificates.crt','-untrusted',CERT/'chain.pem','-verify_hostname',domain,CERT/'cert.pem',quiet=True,check=False)==0 and run('openssl','x509','-in',CERT/'cert.pem','-pubkey','-noout',capture=True,quiet=True)==run('openssl','pkey','-in',CERT/'privkey.pem','-pubout',capture=True,quiet=True)


def obtain_certificate(args):
    if valid_certificate(args.domain):
        say('Reusing existing valid ACME certificate.')
        return
    # A certificate name belonging to a different hostname is never overwritten silently.
    if CERT.exists() and (CERT/'cert.pem').exists():
        if run('openssl','x509','-in',CERT/'cert.pem','-noout','-checkhost',args.domain,quiet=True,check=False):
            raise InstallError('Existing ACME lineage does not match the requested hostname.')
    if CERT.exists() and not (CERT/'cert.pem').is_file():
        raise InstallError('Existing ACME lineage is incomplete; restore it before retrying.')
    # An existing invalid lineage with the same hostname needs repair rather
    # than certbot silently keeping a not-yet-due but unusable certificate.
    renewal = '--force-renewal' if (CERT/'cert.pem').is_file() else '--keep-until-expiring'
    run('certbot', 'certonly', '--standalone', '--non-interactive', '--agree-tos',
        '--email', args.email, '--cert-name', CERT_NAME, renewal,
        '-d', args.domain, timeout=360)
    if not valid_certificate(args.domain):
        raise InstallError('ACME certificate chain, hostname, expiry or key mismatch.')


def install_release(tmp, arch, expected):
    archive = tmp / 'release.tar.gz'
    name = f'x-ui-linux-{arch}.tar.gz'
    url = f'https://github.com/MHSanaei/3x-ui/releases/download/{VERSION}/{name}'
    run('curl','--fail','--silent','--show-error','--location','--proto','=https',
        '--proto-redir','=https','--connect-timeout','15','--max-time','300','--retry','3',
        '--output',archive,url,timeout=360)
    with archive.open('rb') as f:
        if hashlib.file_digest(f, 'sha256').hexdigest() != expected:
            raise InstallError('Official release SHA-256 mismatch.')
    extract = tmp/'extract'
    extract.mkdir()
    with tarfile.open(archive, 'r:gz') as tf:
        for member in tf.getmembers():
            if not (member.name == 'x-ui' or member.name.startswith('x-ui/')) or not (member.isfile() or member.isdir()):
                raise InstallError('Unexpected archive member type or path.')
        tf.extractall(extract, filter='data')
    source = extract/'x-ui'
    for f in (source/'x-ui', source/'bin'/f'xray-linux-{arch}', source/'x-ui.service.debian'):
        if not f.is_file():
            raise InstallError('Unexpected official release layout.')
    # Extract under /usr/local in case /tmp is a different filesystem.
    shutil.copytree(source, APP)
    os.chmod(APP, 0o755)
    for p in (APP/'x-ui', APP/'bin'/f'xray-linux-{arch}'):
        os.chmod(p, 0o755)
    version = run(APP/'x-ui','-v',capture=True,cwd=APP)
    if VERSION.lstrip('v') not in version:
        raise InstallError('Panel binary version mismatch.')
    xray = APP/'bin'/f'xray-linux-{arch}'
    if XRAY_VERSION not in run(xray,'version',capture=True,cwd=APP):
        raise InstallError('Bundled Xray version mismatch.')
    say(f'Official release SHA-256 verified: {VERSION}, Xray {XRAY_VERSION}.')
    return xray


def put_settings(values):
    # Pinned v3.12.0 schema: settings(id, key, value).
    # Only touch pre-start panel settings, never inbound/client tables.
    if not DB.is_file():
        raise InstallError('3x-ui did not initialize its SQLite database.')
    with sqlite3.connect(DB) as conn:
        cols = {r[1] for r in conn.execute('PRAGMA table_info(settings)')}
        if not {'id','key','value'} <= cols:
            raise InstallError('Unexpected settings schema.')
        for key, value in values.items():
            n = conn.execute('SELECT count(*) FROM settings WHERE key=?', (key,)).fetchone()[0]
            if n > 1:
                raise InstallError('Ambiguous database setting: '+key)
            if n:
                conn.execute('UPDATE settings SET value=? WHERE key=?', (value,key))
            else:
                conn.execute('INSERT INTO settings(key,value) VALUES(?,?)', (key,value))
    os.chmod(DB, 0o600)


def prepare_panel(username, password, path, blocks):
    DB_DIR.mkdir(mode=0o700)
    # CLI initializes the official DB and hashes the password. Not printed or logged.
    run(APP/'x-ui','setting','-username',username,'-password',password,
        '-port',str(PANEL_PORT),'-listenIP','127.0.0.1','-webBasePath',path,
        quiet=True,cwd=APP)
    put_settings({'webListen':'127.0.0.1','webPort':str(PANEL_PORT), 'webBasePath':path,
                  'subEnable':'false','subListen':'127.0.0.1','mcpEnable':'false',
                  'tgBotEnable':'false','wechatEnable':'false','publicIpv6Detect':'false'})


class Panel:
    def __init__(self, path):
        self.base = f'http://127.0.0.1:{PANEL_PORT}' + path
        self.origin = f'http://127.0.0.1:{PANEL_PORT}'
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                     urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.csrf = ''

    def request(self, path, obj=None, form=False, method=None):
        headers = {'Accept':'application/json','Origin':self.origin,
                   'Referer':self.base, 'X-Requested-With':'XMLHttpRequest'}
        if self.csrf:
            headers['X-CSRF-Token'] = self.csrf
        body = None
        if obj is not None:
            body = (urllib.parse.urlencode(obj) if form else json.dumps(obj)).encode()
            headers['Content-Type'] = 'application/x-www-form-urlencoded' if form else 'application/json'
        req = urllib.request.Request(self.base+path.lstrip('/'), data=body, headers=headers, method=method)
        with self.opener.open(req,timeout=30) as r:
            data = json.load(r)
        if not isinstance(data, dict) or data.get('success') is not True:
            # Avoid exposing credentials that may be echoed by API validation errors.
            with LOG.open('a') as f:
                f.write('Panel API rejected '+path+': '+str(data.get('msg',''))[:2000]+'\n' if isinstance(data,dict) else 'Invalid API response\n')
            raise InstallError('Panel API rejected '+path)
        return data.get('obj')

    def login(self, username, password):
        deadline = time.monotonic()+60
        while True:
            try:
                self.csrf = self.request('csrf-token')
                break
            except (OSError, ValueError, InstallError):
                if time.monotonic() >= deadline:
                    raise InstallError('Local panel did not start.') from None
                time.sleep(1)
        self.request('login',{'username':username,'password':password},form=True)
        self.csrf = self.request('csrf-token')

    def api(self,path,obj=None,form=False,method=None):
        return self.request('panel/api/'+path,obj,form,method)


def as_obj(value):
    return json.loads(value) if isinstance(value,str) else value


def harden_xray(panel, blocks, xray, tmp):
    # Preserve the upstream API/metrics/policy schema, replace only egress rules.
    wrapper = as_obj(panel.api('xray/',{},form=True))
    config = as_obj(wrapper['xraySetting'])
    direct = {'protocol':'freedom','tag':'direct',
              'settings':{'domainStrategy':'ForceIP', 'finalRules':[
                  {'action':'block','ip':blocks},
                  {'action':'block','network':'tcp','port':'25'},
                  {'action':'allow'}]},
              'streamSettings':{'sockopt':{'domainStrategy':'ForceIP'}}}
    config['outbounds'] = [direct,{'protocol':'blackhole','tag':'blocked','settings':{}}]
    config['dns'] = {'servers':['9.9.9.9','1.1.1.1']}
    config['routing'] = {'domainStrategy':'IPIfNonMatch','rules':[
        {'type':'field','inboundTag':['api'],'outboundTag':'api'},
        {'type':'field','ip':blocks,'outboundTag':'blocked'},
        {'type':'field','network':'tcp','port':'25','outboundTag':'blocked'},
        {'type':'field','protocol':['bittorrent'],'outboundTag':'blocked'}]}
    config['log'] = {'access':'none','loglevel':'warning','dnsLog':False}
    pre = tmp/'xray-template.json'
    put(pre,json_text(config))
    run(xray,'run','-test','-config',pre,cwd=APP,quiet=True,diagnostic=True)
    panel.api('xray/update',{'xraySetting':json.dumps(config)},form=True)
    return config


def keypair():
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,PublicFormat,NoEncryption
    k = X25519PrivateKey.generate()
    return (base64.b64encode(k.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption())).decode(),
            base64.b64encode(k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)).decode())


def b64key():
    return base64.b64encode(secrets.token_bytes(32)).decode()


def client(name, **extra):
    return {'email':name,'enable':True,'limitIp':0,'totalGB':0,'expiryTime':0,
            'subId':secrets.token_hex(16),'comment':'Private owner',**extra}


def tls(domain,alpn):
    return {'serverName':domain,'minVersion':'1.3','maxVersion':'1.3',
            'alpn':[alpn],'rejectUnknownSni':True,'enableSessionResumption':False,
            'certificates':[{'certificateFile':str(CERT/'fullchain.pem'),
                'keyFile':str(CERT/'privkey.pem'),'oneTimeLoading':False,'usage':'encipherment'}]}


def inbound(protocol,remark,port,settings,stream,listen=''):
    return {'remark':remark,'enable':True,'listen':listen,'port':port,
            'protocol':protocol,'settings':settings,'streamSettings':stream,
            'sniffing':{'enabled':protocol != 'amneziawg','destOverride':['http','tls','quic'],
                        'metadataOnly':False,'routeOnly':True},
            'up':0,'down':0,'total':0,'expiryTime':0}


def make_inbounds(domain):
    uid = str(uuid.uuid4())
    path = '/'+secrets.token_hex(16)+'/'; auth = secrets.token_urlsafe(32)
    server_priv,server_pub = keypair(); peer_priv,peer_pub = keypair(); psk = b64key()
    # Use the interoperable AWG 3.x header-protection/PSK subset on the 3.1 engine.
    # No optional timer overrides, custom preambles, or cookie disabling.
    hs = set()
    while len(hs) < 4:
        hs.add(secrets.randbelow(2**31-5)+5)
    h = list(hs)
    # Match the upstream safe padding bounds, without fixed-size fingerprints.
    rand = lambda lo,hi: lo+secrets.randbelow(hi-lo+1)
    s1,s2=rand(15,150),rand(15,150)
    while s1+56==s2:
        s2=rand(15,150)
    jmin=rand(40,89)
    server = {'privateKey':server_priv,'publicKey':server_pub,'subnetIp':'10.89.73.0',
              'subnetCidr':24,'mtu':1280,'primaryDns':'9.9.9.9','secondaryDns':'1.1.1.1',
              'ipv6Enabled':False,'kernelMode':False,
              'jc':rand(3,6),'jmin':jmin,'jmax':jmin+rand(50,250),'s1':s1,'s2':s2,'s3':rand(12,55),'s4':rand(12,27),
              **{f'h{i+1}':str(x) for i,x in enumerate(h)},'headerProtectionKey':b64key(),
              'randomTrailers':False,'disableCookies':False}
    awg_client = client('owner-awg',privateKey=peer_priv,publicKey=peer_pub,
                        preSharedKey=psk,allowedIPs=['10.89.73.2/32'],keepAlive=25)
    # Xray's Hysteria2 inbound uses version 2 in both settings and transport.
    rows = [
        inbound('vless','Private-XHTTP',443,{'clients':[client('owner-xhttp',id=uid,flow='')],
            'decryption':'none','encryption':'none'},
            {'network':'xhttp','security':'tls','tlsSettings':tls(domain,'h2'),
             'xhttpSettings':{'path':path,'host':domain,'mode':'auto'}}),
        inbound('hysteria','Private-Hysteria2',443,{'version':2,'clients':[client('owner-hy2',auth=auth)]},
            {'network':'hysteria','security':'tls','tlsSettings':tls(domain,'h3'),
             'hysteriaSettings':{'version':2},'finalmask':{'quicParams':{'congestion':'bbr'}}}),
        inbound('amneziawg','Private-AWG',AWG_PORT,{'server':server,'clients':[awg_client]}, {})
    ]
    # Export the same protocol fields used by the inbounds. No public link service.
    quote = urllib.parse.quote
    vless = f'vless://{uid}@{domain}:443?'+urllib.parse.urlencode({
        'encryption':'none','security':'tls','sni':domain,'alpn':'h2','type':'xhttp',
        'host':domain,'path':path,'mode':'auto'})+'#Private-XHTTP'
    hy = f'hysteria2://{quote(auth,safe="")}@{domain}:443?'+urllib.parse.urlencode({
        'sni':domain,'insecure':'0'})+'#Private-Hysteria2'
    conf = '[Interface]\n'+f'PrivateKey = {peer_priv}\nAddress = 10.89.73.2/32\nDNS = 9.9.9.9, 1.1.1.1\nMTU = 1280\n'
    for key in ('jc','jmin','jmax','s1','s2','s3','s4','h1','h2','h3','h4','headerProtectionKey'):
        name = {'jc':'Jc','jmin':'Jmin','jmax':'Jmax','headerProtectionKey':'HeaderProtectionKey'}.get(key,key.upper())
        conf += f'{name} = {server[key]}\n'
    conf += f'\n# Private-AWG\n[Peer]\nPublicKey = {server_pub}\nPresharedKey = {psk}\nAllowedIPs = 0.0.0.0/0\nEndpoint = {domain}:{AWG_PORT}\nPersistentKeepalive = 25\n'
    vpn = 'vpn://'+base64.urlsafe_b64encode(conf.encode()).decode().rstrip('=')
    return rows, [vless,hy,vpn],conf


def in_service_cgroup(pid, cgroup):
    try:
        rows = Path(f'/proc/{pid}/cgroup').read_text().splitlines()
    except OSError:
        return False
    return any(row == '0::'+cgroup or row.startswith('0::'+cgroup+'/') for row in rows)


def verify_listeners():
    deadline = time.monotonic()+60
    required = {('tcp',443),('udp',443),('udp',AWG_PORT)}
    cgroup = run('systemctl','show','-p','ControlGroup','--value','x-ui.service',capture=True).strip()
    if not cgroup or cgroup == '/':
        raise InstallError('Could not identify the x-ui service cgroup.')
    while time.monotonic()<deadline:
        ls = listeners(with_pids=True)
        public = {(p,n) for p,a,n,pids in ls
                  if a in ('*','0.0.0.0','::') or not ipaddress.ip_address(a.split('%')[0]).is_loopback}
        if required <= public:
            break
        time.sleep(1)
    else:
        raise InstallError('One or more protocol listeners did not start.')
    panel = [(a,n) for p,a,n,pids in ls if p=='tcp' and n==PANEL_PORT]
    if panel != [('127.0.0.1',PANEL_PORT)]:
        raise InstallError('Panel is not exclusively bound to 127.0.0.1.')
    if any(n==2096 for p,a,n,pids in ls):
        raise InstallError('Unexpected subscription listener.')
    for p,a,n,pids in ls:
        belongs = bool(pids) and all(in_service_cgroup(pid,cgroup) for pid in pids)
        if (p,n) in required or n==PANEL_PORT:
            if not belongs:
                raise InstallError(f'Unexpected listener owner: {p}/{n}.')
        if any(in_service_cgroup(pid,cgroup) for pid in pids) and (p,n) not in required:
            if a not in ('127.0.0.1','::1'):
                raise InstallError(f'Unexpected public service listener: {p}/{n}.')
        if n in (62789,11111) and a not in ('127.0.0.1','::1'):
            raise InstallError('Xray internal API or metrics unexpectedly public.')
    if run('systemctl','is-active','--quiet','x-ui.service',check=False):
        raise InstallError('Panel service is not active.')


def verify_runtime_config(persisted, rows, blocks, xray):
    # Read the configuration produced by the real x-ui process, not merely
    # the JSON we submitted to the API. AWG must have a password-protected
    # loopback SOCKS relay into Xray, which is its actual forwarding path.
    path = APP/'bin'/'config.json'
    try:
        cfg = json.loads(path.read_text())
    except (OSError,ValueError):
        raise InstallError('Xray did not produce a valid runtime configuration.') from None
    if path.stat().st_mode & 0o077:
        raise InstallError('Xray runtime configuration is not root-private.')
    by_proto = {row['protocol']:row for row in persisted}
    ibs = cfg.get('inbounds',[])
    by_tag = {ib.get('tag'):ib for ib in ibs}
    if len(by_tag) != len(ibs):
        raise InstallError('Duplicate Xray inbound tags.')
    expected_tags = {'api'} | {row.get('tag') for row in persisted}
    if set(by_tag) != expected_tags:
        raise InstallError('Unexpected Xray runtime inbound set.')
    for index, protocol in enumerate(('vless','hysteria')):
        ib = by_tag[by_proto[protocol]['tag']]
        want = rows[index]
        stream = ib.get('streamSettings',{})
        ts = stream.get('tlsSettings',{})
        wt = want['streamSettings']['tlsSettings']
        if ib.get('protocol') != protocol or ib.get('port') != 443:
            raise InstallError(protocol+' runtime protocol/port mismatch.')
        if stream.get('network') != want['streamSettings']['network'] or stream.get('security') != 'tls':
            raise InstallError(protocol+' runtime transport mismatch.')
        if any(ts.get(k) != wt[k] for k in ('serverName','minVersion','maxVersion','alpn','rejectUnknownSni')):
            raise InstallError(protocol+' runtime TLS policy mismatch.')
        certs = ts.get('certificates',[])
        if len(certs) != 1 or any(certs[0].get(k) != wt['certificates'][0][k] for k in ('certificateFile','keyFile')):
            raise InstallError(protocol+' runtime certificate mismatch.')
        st = ib.get('settings',{})
        clients = st.get('clients',st.get('users',[]))
        key = 'id' if protocol=='vless' else 'auth'
        if len(clients)!=1 or clients[0].get(key)!=want['settings']['clients'][0][key]:
            raise InstallError(protocol+' runtime client authentication mismatch.')
        if st.get('fallbacks'):
            raise InstallError('Unexpected VLESS fallback.')
        if protocol=='vless':
            if st.get('decryption')!='none' or any(stream.get('xhttpSettings',{}).get(k)!=v for k,v in want['streamSettings']['xhttpSettings'].items()):
                raise InstallError('XHTTP runtime settings mismatch.')
        else:
            if st.get('version')!=2 or stream.get('hysteriaSettings',{}).get('version')!=2 or stream.get('finalmask',{}).get('quicParams',{}).get('congestion')!='bbr':
                raise InstallError('Hysteria 2 runtime version/congestion mismatch.')
            if stream.get('hysteriaSettings',{}).get('masquerade',{}).get('type','').lower() not in ('','404'):
                raise InstallError('Unexpected Hysteria masquerade.')
    awg = by_proto['amneziawg']
    stored = as_obj(awg['settings'])
    want = rows[2]['settings']
    if len(stored.get('clients',[]))!=1 or any(stored['clients'][0].get(k)!=want['clients'][0][k] for k in ('enable','email','privateKey','publicKey','preSharedKey','allowedIPs')):
        raise InstallError('AWG runtime peer does not match the exported configuration.')
    if any(stored['server'].get(k)!=want['server'][k] for k in ('privateKey','publicKey','subnetIp','subnetCidr','mtu','jc','jmin','jmax','s1','s2','s3','s4','h1','h2','h3','h4','headerProtectionKey')):
        raise InstallError('AWG runtime server parameters differ from the exported configuration.')
    if stored['server'].get('kernelMode',False) or stored['server'].get('ipv6Enabled',False):
        raise InstallError('Unexpected AWG backend or IPv6 alias mode.')
    relay = by_tag[awg['tag']]
    relay_port = 65101 + (int(awg['id'])-1) % 435
    rs = relay.get('settings',{})
    accounts = rs.get('accounts',[])
    if (relay.get('protocol')!='socks' or relay.get('listen')!='127.0.0.1' or relay.get('port')!=relay_port or
        rs.get('auth')!='password' or rs.get('udp') is not True or len(accounts)!=1 or
        accounts[0].get('user')!=rows[2]['settings']['clients'][0]['email'] or not accounts[0].get('pass')):
        raise InstallError('AWG authenticated loopback relay is missing or incorrect.')
    sockets = listeners(with_pids=True)
    cg = run('systemctl','show','-p','ControlGroup','--value','x-ui.service',capture=True).strip()
    if not any(p=='tcp' and a=='127.0.0.1' and n==relay_port and pids and all(in_service_cgroup(pid,cg) for pid in pids) for p,a,n,pids in sockets):
        raise InstallError('AWG loopback relay TCP listener is missing.')
    outbounds = cfg.get('outbounds',[])
    if [(o.get('tag'),o.get('protocol')) for o in outbounds] != [('direct','freedom'),('blocked','blackhole')]:
        raise InstallError('Unexpected Xray runtime outbound (external relay or fallback).')
    direct = outbounds[0]
    policy = direct.get('settings',{})
    rules = policy.get('finalRules',[])
    if (policy.get('domainStrategy')!='ForceIP' or
        direct.get('streamSettings',{}).get('sockopt',{}).get('domainStrategy')!='ForceIP' or
        len(rules)!=3 or rules[0].get('action')!='block' or set(rules[0].get('ip',[]))!=set(blocks) or
        rules[1].get('action')!='block' or str(rules[1].get('port'))!='25' or rules[2]!={'action':'allow'}):
        raise InstallError('Runtime egress finalRules were changed or dropped.')
    routes = cfg.get('routing',{}).get('rules',[])
    if any(r.get('outboundTag')=='api' and r.get('inboundTag')!=['api'] for r in routes):
        raise InstallError('An unexpected route exposes the internal Xray API.')
    if not any(r.get('outboundTag')=='blocked' and set(r.get('ip',[]))==set(blocks) for r in routes):
        raise InstallError('Runtime private-destination routing rule is missing.')
    if direct.get('streamSettings',{}).get('sockopt',{}).get('dialerProxy') or direct.get('proxySettings'):
        raise InstallError('Unexpected external egress detour.')
    # Same binary, same on-disk config as the running service.
    run(xray,'run','-test','-c',path,cwd=APP,quiet=True)
    say('Runtime Xray config, credential binding and AWG loopback relay checked.')


def tls_check(domain):
    # s_client can print binary HTTP/2 frames on stdout after the handshake.
    # Use Python's TLS socket directly; never decode application data as text.
    context = ssl.create_default_context(cafile='/etc/ssl/certs/ca-certificates.crt')
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols(['h2'])
    try:
        with socket.create_connection(('127.0.0.1', 443), timeout=15) as raw:
            with context.wrap_socket(raw, server_hostname=domain) as conn:
                if conn.version() != 'TLSv1.3' or conn.selected_alpn_protocol() != 'h2':
                    raise InstallError('TCP TLS 1.3 / h2 negotiation did not pass.')
    except OSError as exc:
        raise InstallError(f'TCP TLS handshake failed: {exc}') from None


def install_units():
    # Retain official upstream hardened systemd unit. Add a firewall prerequisite.
    unit = (APP/'x-ui.service.debian').read_text()
    if '[Unit]' not in unit or 'ExecStart=/usr/local/x-ui/x-ui' not in unit:
        raise InstallError('Unexpected release systemd unit.')
    unit = unit.replace('[Unit]','[Unit]\nRequires=nftables.service x-ui-private-firewall.service\nAfter=nftables.service x-ui-private-firewall.service',1)
    put(UNIT,unit,0o644)
    put(FW_UNIT,'''[Unit]
Description=Private 3x-ui inbound firewall
Requires=nftables.service
After=network-pre.target nftables.service
Before=x-ui.service
PartOf=nftables.service

[Service]
Type=oneshot
ExecStart=/usr/sbin/nft -f /etc/x-ui-private.nft
ExecReload=/usr/sbin/nft -f /etc/x-ui-private.nft
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
''',0o644)
    run('systemctl','daemon-reload')
    run('systemctl','start','x-ui-private-firewall.service')
    run('systemctl','start','x-ui.service')


def main(args):
    check_platform(args)
    arch, digest = ASSETS[platform.machine()]
    say('Installing required Debian packages only.')
    run('apt-get','update',timeout=600)
    run('apt-get','install','-y','--no-install-recommends','ca-certificates','curl','openssl',
        'certbot','nftables','iproute2','python3-cryptography','procps','kmod',timeout=900)
    local = addresses()
    dns = domain_addresses(args.domain,local)
    check_ports(args.ssh_port)
    if run('nft','list','table','inet',FW_TABLE,quiet=True,check=False)==0:
        raise InstallError('Existing deployment firewall table; refusing to replace it.')
    # A fresh host is expected. Starting a previously inactive nftables
    # service could erase a firewall managed by another tool, so refuse that.
    if run('systemctl','is-active','--quiet','nftables.service',check=False)!=0:
        if run('nft','list','ruleset',capture=True).strip():
            raise InstallError('Existing live firewall without active nftables.service; refusing to start it.')
    if any(run('systemctl','is-active','--quiet',u,check=False)==0 for u in ('firewalld.service','ufw.service')):
        raise InstallError('Another firewall manager is active; use one firewall manager.')
    say('DNS matches VPS; required ports are free.')
    route_local = {a.ipv4_mapped if a.version == 6 and a.ipv4_mapped is not None else a for a in local}
    blocks = list(dict.fromkeys(BLOCK+[f'{a}/{a.max_prefixlen}' for a in sorted(route_local,key=lambda x:(x.version,int(x))) if not a.is_loopback]))
    old_sysctl = {}
    owned = False
    stage = 'prepare'
    try:
        owned=True
        # All paths were confirmed absent before any writes.
        stage='firewall'
        install_firewall(args,False)
        prepare_nft_persistence()
        stage='certificate'
        obtain_certificate(args)
        stage='release'
        with tempfile.TemporaryDirectory(prefix='x-ui-private-') as name:
            tmp=Path(name)
            xray=install_release(tmp,arch,digest)
            stage='BBR'
            for k in ('net.core.default_qdisc','net.ipv4.tcp_congestion_control'):
                old_sysctl[k]=run('sysctl','-n',k,capture=True).strip()
            run('modprobe','tcp_bbr',quiet=True,check=False)
            if 'bbr' not in run('sysctl','-n','net.ipv4.tcp_available_congestion_control',capture=True).split():
                raise InstallError('Running kernel does not provide BBR.')
            run('sysctl','-w','net.core.default_qdisc=fq')
            run('sysctl','-w','net.ipv4.tcp_congestion_control=bbr')
            put(SYSCTL,'net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n',0o644)
            username='owner-'+secrets.token_hex(4); password=secrets.token_urlsafe(32)
            path='/'+secrets.token_hex(16)+'/'
            stage='panel initialization'
            prepare_panel(username,password,path,blocks)
            install_units()
            panel=Panel(path); panel.login(username,password)
            stage='routing policy'
            harden_xray(panel,blocks,xray,tmp)
            stage='three inbound configurations'
            rows,links,conf=make_inbounds(args.domain)
            for row in rows:
                say('Adding '+row['remark'])
                panel.api('inbounds/add',row)
            persisted=panel.api('inbounds/list')
            if not isinstance(persisted,list) or {x['protocol'] for x in persisted}!={'vless','hysteria','amneziawg'} or len(persisted)!=3 or not all(x['enable'] for x in persisted):
                raise InstallError('Persisted inbound set does not match requested deployment.')
            # Confirm the AWG client key and PSK survived panel normalization.
            awg=next(x for x in persisted if x['protocol']=='amneziawg')
            got=as_obj(awg['settings'])
            expected=rows[2]['settings']
            for key in ('privateKey','publicKey','headerProtectionKey'):
                if got['server'].get(key)!=expected['server'][key]:
                    raise InstallError('AWG server key changed during persistence.')
            for key in ('privateKey','publicKey','preSharedKey'):
                if got['clients'][0].get(key)!=expected['clients'][0][key]:
                    raise InstallError('AWG client key changed during persistence.')
            # Persist all generated configuration before enabling public ingress.
            stage='service startup checks'
            run('systemctl','restart','x-ui.service')
            verify_listeners()
            stage='TLS handshake'
            tls_check(args.domain)
            # The live panel database must still contain the exact original credentials.
            panel=Panel(path); panel.login(username,password)
            actual=panel.api('inbounds/list')
            by_protocol={row['protocol']:row for row in actual}
            for protocol,key,i in (('vless','id',0),('hysteria','auth',1)):
                saved=as_obj(by_protocol[protocol]['settings'])['clients'][0]
                if saved.get(key)!=rows[i]['settings']['clients'][0][key]:
                    raise InstallError(protocol+' authentication changed during persistence.')
            stage='runtime config checks'
            verify_runtime_config(actual,rows,blocks,xray)
            stage='client files'
            RESULT.mkdir(mode=0o700)
            put(RESULT/'links.txt','\n'.join(links)+'\n')
            put(RESULT/'subscription.txt',base64.b64encode(('\n'.join(links)+'\n').encode()).decode()+'\n')
            put(RESULT/'amneziawg.conf',conf)
            put(RESULT/'panel.txt',f'URL: http://127.0.0.1:{PANEL_PORT}{path}\nUsername: {username}\nPassword: {password}\n')
            put(RESULT/'status.json',json_text({'panel_version':VERSION,'xray_version':XRAY_VERSION,
                'domain':args.domain,'dns_addresses':sorted(map(str,dns)),
                'installer_revision':'1.1.2','listeners':'started','tcp_tls_h2':'passed','runtime_config':'checked','end_to_end':'not tested',
                'private_destination_enforcement':'Xray routing and freedom finalRules; no independent kernel egress ACL',
                'awg_engine':'3.1 with conservative 3.x header protection and PSK','awg_tunnel':'IPv4 only',
                'public_subscription':False}))
            stage='certificate renewal'
            RENEW.parent.mkdir(parents=True,exist_ok=True)
            put(RENEW,f'#!/bin/sh\nset -eu\nif [ "${{RENEWED_LINEAGE:-}}" = "{CERT}" ]; then\n  systemctl try-restart x-ui.service\nfi\n',0o755)
            run('systemctl','enable','--now','certbot.timer')
            stage='publish listeners'
            run('systemctl','enable','x-ui-private-firewall.service','x-ui.service')
            install_firewall(args,True)
            say('Deployment configured and listeners started. No end-to-end success is claimed.')
            say('Client links: /root/3x-ui-private/links.txt')
            say('Panel credentials: /root/3x-ui-private/panel.txt (local only)')
    except (Exception,KeyboardInterrupt) as exc:
        # Leave ACME certificates and installed Debian packages intact.
        say(f'FAILED at {stage}: {type(exc).__name__}: {exc if isinstance(exc,InstallError) else "see protected log"}')
        with LOG.open('a') as f:
            f.write(f'Failed stage: {stage}; {type(exc).__name__}\n')
            traceback.print_exc(file=f)
            try:
                p=subprocess.run(['journalctl','-u','x-ui.service','-n','60','--no-pager'],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,encoding='utf-8',errors='replace',timeout=10)
                f.write(p.stdout)
            except Exception:
                pass
        if owned:
            # Stop first; never remove the firewall while a failed service is still running.
            # Close our public listeners before attempting a stop. Failure to
            # stop is never treated as proof that the process has exited.
            if FW_FILE.exists():
                try:
                    install_firewall(args,False)
                except Exception:
                    say('Could not close the managed firewall; attempting service stop.')
            stop_failed = False
            if UNIT.exists():
                try:
                    run('systemctl','disable','--now','x-ui.service',quiet=True,check=False)
                    stop_failed = run('systemctl','stop','x-ui.service',quiet=True,check=False)!=0
                    state = run('systemctl','show','-p','ActiveState','--value','x-ui.service',capture=True,quiet=True).strip()
                    pid = run('systemctl','show','-p','MainPID','--value','x-ui.service',capture=True,quiet=True).strip()
                    stop_failed |= state not in ('inactive','failed') or pid != '0'
                except InstallError:
                    stop_failed = True
            if stop_failed:
                say('Service stop could not be confirmed. Keeping firewall and recovery files in place.')
                raise SystemExit(1)
            run('systemctl','disable','--now','x-ui-private-firewall.service',quiet=True,check=False)
            try:
                restore_nft_persistence()
            except (OSError,InstallError):
                say('Could not restore nftables.conf; keeping recovery files and closed firewall.')
                try:
                    install_firewall(args,False)
                except Exception:
                    pass
                raise SystemExit(1)
            for p in (UNIT,FW_UNIT,FW_FILE,SYSCTL,RENEW):
                p.unlink(missing_ok=True)
            run('systemctl','daemon-reload',quiet=True,check=False)
            for p in (APP,DB_DIR,RESULT):
                if p.is_dir(): shutil.rmtree(p)
            run('nft','delete','table','inet',FW_TABLE,quiet=True,check=False)
            for k,v in old_sysctl.items():
                run('sysctl','-w',f'{k}={v}',quiet=True,check=False)
        say('Deployment stopped. Existing/issued certificate retained. Log: '+str(LOG))
        raise SystemExit(1)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--domain',required=True,help='Public DNS hostname, pointing directly to VPS')
    parser.add_argument('--email',required=True,help='ACME account contact')
    parser.add_argument('--ssh-port',type=int,default=22,metavar='PORT',help='Existing SSH port to preserve; 0 closes SSH (serial console only)')
    args=parser.parse_args(); args.domain=args.domain.lower().rstrip('.')
    os.umask(0o077)
    if os.geteuid()!=0:
        sys.exit('Run as root.')
    with open('/run/lock/x-ui-private-install.lock','a') as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            sys.exit('Another installation is running.')
        try:
            main(args)
        except (InstallError,OSError) as exc:
            sys.exit(str(exc))
