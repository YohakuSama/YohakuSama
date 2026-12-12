#!/usr/bin/env bash
# Yohaku / Debian 13: isolated AnyTLS + ShadowQUIC experiment.
# Usage: bash deploy-rust-lab.sh PUBLIC_IPV4 [EXISTING_MIHOMO_PROFILE]
# Optional environment: ANYTLS_PORT=34443 SHADOWQUIC_PORT=34444
# No ingress firewall rules are changed. A new, service-UID-only egress guard is installed.
# Optional: ANYTLS_CERT=/path/cert.pem ANYTLS_KEY=/path/key.pem ANYTLS_SNI=your.domain
# The source profile, existing services, routing rules, sysctl and packages are not changed.
set -Eeuo pipefail
umask 077
BASE=/opt/yohaku-rust-lab
OUT=/root/mihomo-pq-lab-client.yaml
ANY_UNIT=yohaku-anytls-lab.service
SQ_UNIT=yohaku-shadowquic-lab.service
GUARD_UNIT=yohaku-rust-lab-egress.service
ANY_USER=yohaku-anytls-lab
SQ_USER=yohaku-shadowquic-lab
NFT_TABLE=yohaku_rust_lab
SRC=${2:-/root/mihomo-pq-client.yaml}
PUBLIC_IP=${1:-}
AP=${ANYTLS_PORT:-34443}
SP=${SHADOWQUIC_PORT:-34444}
CERT=${ANYTLS_CERT:-}
KEY=${ANYTLS_KEY:-}
SNI=${ANYTLS_SNI:-$PUBLIC_IP}
JLS_HOST=cloudflare.com
WORK=''; STAGE=''; TEST_PID=''; SENTINEL_PID=''
BASE_CREATED=0; OUT_CREATED=0; DONE=0; GUARD_CREATED=0; GUARD_ARMED=0
NEW_UNITS=(); NEW_USERS=()
PHASE=preflight
log() { printf '[rust-lab] %s\n' "$*"; }
fail() { printf '[rust-lab] ERROR (%s): %s\n' "$PHASE" "$*" >&2; exit 1; }
stop_test() {
    if [[ -n $TEST_PID ]]; then
        kill "$TEST_PID" 2>/dev/null || true
        wait "$TEST_PID" 2>/dev/null || true
        TEST_PID=''
    fi
}
cleanup() {
    local rc=$?
    trap - EXIT
    set +e
    stop_test
    if [[ -n $SENTINEL_PID ]]; then kill "$SENTINEL_PID" 2>/dev/null; wait "$SENTINEL_PID" 2>/dev/null; fi
    if (( ! DONE )); then
        log "Installation did not complete (phase: $PHASE). Rolling back only this invocation."
        local unit state pid user safe=1
        for unit in "${NEW_UNITS[@]}"; do
            systemctl disable --now "$unit" >/dev/null 2>&1
            state=$(systemctl show -p ActiveState --value "$unit" 2>/dev/null)
            pid=$(systemctl show -p MainPID --value "$unit" 2>/dev/null)
            if [[ $pid != 0 || ( $state != inactive && $state != failed ) ]]; then safe=0; fi
        done
        if (( ! safe )); then
            log 'Cannot prove lab services stopped. Preserving new egress guard and credentials; original PQ untouched.'
            [[ -z $STAGE ]] || rm -f -- "$STAGE"
            [[ -z $WORK ]] || rm -rf -- "$WORK"
            exit 1
        fi
        for unit in "${NEW_UNITS[@]}"; do rm -f -- "/etc/systemd/system/$unit"; done
        if (( GUARD_CREATED )); then
            systemctl stop "$GUARD_UNIT" >/dev/null 2>&1
            rm -f -- "/etc/systemd/system/$GUARD_UNIT"
        fi
        if (( GUARD_ARMED )) && nft list table inet "$NFT_TABLE" >/dev/null 2>&1; then
            if ! nft delete table inet "$NFT_TABLE"; then
                log 'Could not delete lab-only nftables table; keeping service accounts and files for manual recovery.'
                exit 1
            fi
        fi
        if (( GUARD_CREATED || ${#NEW_UNITS[@]} )); then systemctl daemon-reload >/dev/null 2>&1; fi
        for user in "${NEW_USERS[@]}"; do userdel "$user" >/dev/null 2>&1 || log "Could not remove new lab user: $user"; done
        if (( OUT_CREATED )); then rm -f -- "$OUT"; fi
        if (( BASE_CREATED )); then rm -rf -- "$BASE"; fi
        if [[ -n $WORK && -d $WORK ]]; then
            local diag
            diag=$(mktemp -d /root/yohaku-rust-lab-failure.XXXXXXXX)
            # Logs only, not credentials, keys or profiles.
            for f in "$WORK"/*.log; do [[ -f $f ]] && cp -- "$f" "$diag/"; done
            printf 'phase=%s\nexit=%s\n' "$PHASE" "$rc" > "$diag/result.txt"
            log "Root-only diagnostic logs: $diag"
        fi
    fi
    [[ -z $STAGE ]] || rm -f -- "$STAGE"
    [[ -z $WORK ]] || rm -rf -- "$WORK"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
[[ $(id -u) == 0 ]] || fail 'Run as root on the VPS.'
[[ -r /etc/os-release ]] || fail 'Cannot identify OS.'
. /etc/os-release
[[ ${ID:-} == debian && ${VERSION_ID:-} == 13 ]] || fail 'Debian 13 required.'
for cmd in curl openssl python3 sha256sum gzip tar install ss systemctl flock timeout nft useradd userdel getent runuser cmp; do
    command -v "$cmd" >/dev/null || fail "Missing prerequisite: $cmd"
done
python3 -c 'import yaml' >/dev/null 2>&1 || fail 'Python PyYAML is required (Debian package python3-yaml). Nothing was changed.'
[[ -n $PUBLIC_IP ]] || fail 'Usage: bash deploy-rust-lab.sh PUBLIC_IPV4 [EXISTING_MIHOMO_PROFILE]'
[[ -f $SRC && -r $SRC ]] || fail "Original client profile not found: $SRC"
[[ ! -e $BASE && ! -L $BASE && ! -e $OUT && ! -L $OUT ]] || fail 'Lab directory or merged profile already exists. No overwrite.'
mkdir -p /run/lock
exec 9>/run/lock/yohaku-rust-lab.lock
flock -n 9 || fail 'Another lab installer is running.'
systemctl show -p Version >/dev/null || fail 'systemd is unavailable.'
for unit in "$ANY_UNIT" "$SQ_UNIT" "$GUARD_UNIT"; do
    [[ $(systemctl show "$unit" -p LoadState --value) == not-found ]] || fail "Service exists: $unit"
    [[ ! -e /etc/systemd/system/$unit && ! -L /etc/systemd/system/$unit ]] || fail "Unit path exists: $unit"
done
if nft list table inet "$NFT_TABLE" >/dev/null 2>&1; then fail "Existing lab nftables table: $NFT_TABLE"; fi
nft list tables >/dev/null || fail 'Cannot access nftables.'
for user in "$ANY_USER" "$SQ_USER"; do
    if getent passwd "$user" >/dev/null || getent group "$user" >/dev/null; then fail "Existing account or group: $user"; fi
done
python3 - "$PUBLIC_IP" "$AP" "$SP" "$SNI" <<'PY'
import ipaddress, re, socket, sys
ip=ipaddress.IPv4Address(sys.argv[1])
if not ip.is_global: raise SystemExit('Specify a public IPv4 address.')
a,b=(int(x) for x in sys.argv[2:4])
if a==b or not all(1025<=p<=65535 for p in (a,b)): raise SystemExit('Ports must be distinct and in 1025..65535.')
sni=sys.argv[4]
try: ipaddress.ip_address(sni)
except ValueError:
    if len(sni)>253 or not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?',sni): raise SystemExit('Invalid ANYTLS_SNI.')
for p,t in ((a,socket.SOCK_STREAM),(b,socket.SOCK_DGRAM)):
    with socket.socket(socket.AF_INET,t) as s: s.bind(('0.0.0.0',p))
PY
if [[ -n $CERT || -n $KEY ]]; then
    [[ -n $CERT && -n $KEY && -r $CERT && -r $KEY ]] || fail 'Set both ANYTLS_CERT and ANYTLS_KEY to readable PEM files.'
fi
case $(uname -m) in
    x86_64)
        ANY_ASSET=anytls-linux-x86_64-musl-0.5.7.tar.gz
        ANY_SHA=a4b43e964d0376b07a9e7c748c797e8f5e16d1467a3f6312919334b09779f0cb
        SQ_ASSET=shadowquic-x86_64-linux-musl
        SQ_SHA=394decdc83e8f681ad2a30d158383381a34341cfa58d6b165f760a1385eb3630
        MH_ASSET=mihomo-linux-amd64-compatible-v1.19.34.gz
        MH_SHA=2763f5b414527f7baf6dc57e3f82f3ab561eedf34bfd7c2f2cde1f7e592efe06
        ;;
    aarch64)
        ANY_ASSET=anytls-linux-aarch64-0.5.7.tar.gz
        ANY_SHA=5ac68caff8461490c774dd58cbf8f21110c55324c9fe8f0e2eb2e94a0f5885f5
        SQ_ASSET=shadowquic-aarch64-linux-musl
        SQ_SHA=1a877cb248cf033fc5076a08e814b675a267f24cb0a82fc5598332a6a1588f55
        MH_ASSET=mihomo-linux-arm64-v1.19.34.gz
        MH_SHA=daaf78a6240a282cdfd75bcbf98fe321f6bd52765cc29e79f344191198f0b50f
        ;;
    *) fail 'Only x86_64 and aarch64 are supported.' ;;
esac
WORK=$(mktemp -d /tmp/yohaku-rust-lab.XXXXXXXX)
SOURCE_SHA=$(sha256sum -- "$SRC" | cut -d ' ' -f 1)
cp -- "$SRC" "$WORK/original.yaml"
[[ $(sha256sum "$WORK/original.yaml" | cut -d ' ' -f 1) == "$SOURCE_SHA" ]] || fail 'Source profile changed while reading it.'
# Validate the expected source layout BEFORE downloading or installing anything.
python3 - "$WORK/original.yaml" <<'PY'
import sys,yaml
from pathlib import Path
c=yaml.safe_load(Path(sys.argv[1]).read_text())
if not isinstance(c,dict): raise SystemExit('Invalid source YAML mapping.')
ps=c.get('proxies'); gs=c.get('proxy-groups'); rules=c.get('rules')
if not isinstance(ps,list) or not isinstance(gs,list) or not isinstance(rules,list): raise SystemExit('Source needs proxies, proxy-groups, rules.')
if any(not isinstance(x,dict) or not isinstance(x.get('name'),str) for x in ps+gs): raise SystemExit('Invalid proxy/group entry.')
names=[x['name'] for x in ps+gs]
if len(set(names))!=len(names): raise SystemExit('Duplicate proxy/group names.')
if not {'VLESS-PQ','HY2-PQ'} <= {x['name'] for x in ps}: raise SystemExit('Expected existing VLESS-PQ and HY2-PQ not found.')
if not {'Reliable','Datagram'} <= {x['name'] for x in gs}: raise SystemExit('Expected existing Reliable and Datagram groups not found.')
if {'AnyTLS-Rust','ShadowQUIC-Rust'} & set(names): raise SystemExit('Lab node names already exist.')
for name in ('Reliable','Datagram'):
    g=next(x for x in gs if x['name']==name)
    if g.get('type')!='select' or not isinstance(g.get('proxies'),list) or not g['proxies'] or g.get('use') or g.get('include-all-providers'):
        raise SystemExit('Expected explicit manual select group: '+name)
# Preserve rule order and policy verbatim. AnyTLS 0.5.7 supports both UoT v2 modes,
# so UDP routed through Reliable does not require a special first rule.
if not rules or any(not isinstance(rule,str) or not rule.strip() for rule in rules):
    raise SystemExit('Expected a nonempty list of routing rules.')
# Implicit all-proxy groups can silently auto-select new nodes. Refuse rather than alter them.
if any(g.get('include-all') or g.get('include-all-proxies') for g in gs): raise SystemExit('Source contains include-all proxy groups. Refusing implicit lab mixing; original remains untouched.')
PY
PHASE=download
fetch() { curl --noproxy '*' --proto '=https' --proto-redir '=https' -fLsS --retry 2 --connect-timeout 15 --max-time 240 -o "$2" "$1"; }
check_sha() { printf '%s  %s\n' "$1" "$2" | sha256sum -c -; }
log 'Downloading pinned upstream release binaries (no packages installed).'
fetch "https://github.com/mkrss/anytls-rs/releases/download/v0.5.7/$ANY_ASSET" "$WORK/anytls.tar.gz"
check_sha "$ANY_SHA" "$WORK/anytls.tar.gz"
fetch "https://github.com/spongebob888/shadowquic/releases/download/v0.4.15/$SQ_ASSET" "$WORK/shadowquic"
check_sha "$SQ_SHA" "$WORK/shadowquic"
fetch "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.34/$MH_ASSET" "$WORK/mihomo.gz"
check_sha "$MH_SHA" "$WORK/mihomo.gz"
python3 - "$WORK" <<'PY'
import pathlib,shutil,sys,tarfile
p=pathlib.Path(sys.argv[1])
with tarfile.open(p/'anytls.tar.gz','r:gz') as t:
    matches=[m for m in t.getmembers() if m.isfile() and pathlib.PurePosixPath(m.name).name=='anytls-server']
    if len(matches)!=1: raise SystemExit('Unexpected AnyTLS archive layout.')
    with t.extractfile(matches[0]) as src,(p/'anytls-server').open('wb') as dst: shutil.copyfileobj(src,dst)
PY
gzip -dc "$WORK/mihomo.gz" > "$WORK/mihomo"
chmod 0700 "$WORK/anytls-server" "$WORK/shadowquic" "$WORK/mihomo"
"$WORK/anytls-server" --help > "$WORK/anytls-help.log" 2>&1
"$WORK/shadowquic" --version > "$WORK/shadowquic-version.log" 2>&1
"$WORK/mihomo" -v > "$WORK/mihomo-version.log" 2>&1
grep -Fq v1.19.34 "$WORK/mihomo-version.log" || fail 'Unexpected temporary Mihomo version.'
PHASE=config
log 'Creating independent credentials and a new client profile.'
mkdir -m 0700 "$WORK/config"
if [[ -n $CERT ]]; then
    install -m 0600 "$CERT" "$WORK/config/anytls.crt"
    install -m 0600 "$KEY" "$WORK/config/anytls.key"
else
    # Private certificate, pinned by SHA-256 in the Mihomo node. No trust-store changes.
    SAN=$(python3 - "$SNI" <<'PY'
import ipaddress,sys
s=sys.argv[1]
try: ipaddress.ip_address(s); print('IP:'+s)
except ValueError: print('DNS:'+s)
PY
)
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -sha256 -days 365 \
        -subj "/CN=$SNI" -addext "subjectAltName=$SAN" \
        -keyout "$WORK/config/anytls.key" -out "$WORK/config/anytls.crt" > "$WORK/cert.log" 2>&1
fi
# Reject mismatched key and certificate; pin the first certificate in the chain.
openssl x509 -in "$WORK/config/anytls.crt" -noout -checkend 0 >/dev/null
openssl x509 -in "$WORK/config/anytls.crt" -pubkey -noout > "$WORK/cert-pub.pem"
openssl pkey -in "$WORK/config/anytls.key" -pubout > "$WORK/key-pub.pem"
cmp -s "$WORK/cert-pub.pem" "$WORK/key-pub.pem" || fail 'AnyTLS certificate and private key do not match.'
FP=$(openssl x509 -in "$WORK/config/anytls.crt" -outform DER | sha256sum | cut -d ' ' -f 1)
python3 - "$WORK" "$PUBLIC_IP" "$AP" "$SP" "$SNI" "$FP" "$JLS_HOST" <<'PY'
import copy,json,pathlib,secrets,sys,yaml
work=pathlib.Path(sys.argv[1]); ip,ap,sp,sni,fp,jls=sys.argv[2:]; ap,sp=int(ap),int(sp)
orig=yaml.safe_load((work/'original.yaml').read_text()); c=copy.deepcopy(orig)
any_pw=secrets.token_hex(32); sq_pw=secrets.token_hex(32); user='lab-'+secrets.token_hex(8)
(work/'config/anytls.password').write_text(any_pw+'\n')
shadow={'inbounds':[{'tag':'lab-in','type':'shadowquic','bind-addr':f'0.0.0.0:{sp}',
                     'users':[{'username':user,'password':sq_pw}], 'server-name':jls,
                     'jls-upstream':{'addr':jls+':443'},'alpn':['h3'],
                     'congestion-control':'bbr','zero-rtt':False}],
        'outbounds':[{'tag':'direct-outbound','type':'direct','dns-strategy':'prefer-ipv4'}],
        'log-level':'info'}
(work/'config/shadowquic.yaml').write_text(yaml.safe_dump(shadow,sort_keys=False))
lab=[{'name':'AnyTLS-Rust','type':'anytls','server':ip,'port':ap,'password':any_pw,
      'sni':sni,'fingerprint':fp,'skip-cert-verify':False,'udp':True},
     {'name':'ShadowQUIC-Rust','type':'shadowquic','server':ip,'port':sp,'username':user,'password':sq_pw,
      'sni':jls,'alpn':['h3'],'zero-rtt':False,'udp-over-stream':False,'congestion-controller':'bbr'}]
c['proxies'].extend(copy.deepcopy(lab))
# The existing explicit select groups keep all old choices in their original order.
for name,node in [('Reliable','AnyTLS-Rust'),('Datagram','ShadowQUIC-Rust')]:
    next(g for g in c['proxy-groups'] if g['name']==name)['proxies'].append(node)
assert c['rules']==orig['rules'] and c['proxies'][:len(orig['proxies'])]==orig['proxies']
(work/'merged.yaml').write_text(yaml.safe_dump(c,sort_keys=False,allow_unicode=True))
(work/'lab.json').write_text(json.dumps(lab))
# Separate manual node-only smoke configs will be made from lab.json, not the running profile.
print('Preserved original proxies and all routing rules. Lab choices are manual.')
PY
mkdir -m 0700 "$WORK/validate-core"
# A separate directory prevents writing caches into the existing Mihomo home.
"$WORK/mihomo" -t -d "$WORK/validate-core" -f "$WORK/merged.yaml" > "$WORK/merged-check.log" 2>&1 || fail 'Merged profile rejected by the isolated Mihomo core. Original profile remains intact.'
PHASE=install
log 'Installing two new systemd services.'
mkdir -m 0755 "$BASE"; BASE_CREATED=1
for user in "$ANY_USER" "$SQ_USER"; do
    useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$user"
    NEW_USERS+=("$user")
    [[ $(id -u "$user") -gt 0 && $(id -gn "$user") == "$user" ]] || fail "Unexpected lab account: $user"
done
AU=$(id -u "$ANY_USER"); SU=$(id -u "$SQ_USER")
[[ $AU != "$SU" ]] || fail 'Lab UIDs must be distinct.'
install -d -m 0755 "$BASE/bin"
install -d -m 0700 "$BASE/config"
install -m 0755 "$WORK/anytls-server" "$BASE/bin/anytls-server"
install -m 0755 "$WORK/shadowquic" "$BASE/bin/shadowquic"
for f in anytls.password anytls.crt anytls.key shadowquic.yaml; do install -m 0600 "$WORK/config/$f" "$BASE/config/$f"; done
# A private resolv.conf for ShadowQUIC only. AnyTLS uses its own explicit DNS resolvers. The host DNS file is not edited.
printf 'nameserver 1.1.1.1\nnameserver 9.9.9.9\noptions timeout:2 attempts:2\n' > "$BASE/config/resolv.conf"
chmod 0644 "$BASE/config/resolv.conf"
# Equivalent IPv4 private-target policy to the existing PQ service, scoped to new UIDs.
cat > "$BASE/config/egress.nft" <<NFT
 table inet $NFT_TABLE
 flush table inet $NFT_TABLE
 table inet $NFT_TABLE {
   chain output {
     type filter hook output priority filter; policy accept;
     meta skuid { $AU, $SU } ct state established,related accept
     meta skuid { $AU, $SU } fib daddr type local reject
     meta skuid { $AU, $SU } ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/3, 168.63.129.16/32, $PUBLIC_IP/32 } reject
     meta skuid { $AU, $SU } meta nfproto ipv6 reject
     meta skuid { $AU, $SU } tcp dport 25 reject
     meta skuid { $AU, $SU } udp dport 25 reject
   }
 }
NFT
nft -c -f "$BASE/config/egress.nft" || fail 'Lab egress guard validation failed.'
cat > "$WORK/$GUARD_UNIT" <<UNIT
[Unit]
Description=Yohaku Rust lab dedicated egress guard
After=nftables.service
Before=$ANY_UNIT $SQ_UNIT
PartOf=nftables.service
ReloadPropagatedFrom=nftables.service
[Service]
Type=oneshot
ExecStart=/usr/sbin/nft -f $BASE/config/egress.nft
ExecReload=/usr/sbin/nft -f $BASE/config/egress.nft
RemainAfterExit=yes
UNIT

# The upstream AnyTLS executable only accepts a password argument. Read it from
# a systemd credential rather than writing the secret into the public unit file.
cat > "$BASE/bin/run-anytls" <<'SH'
#!/bin/sh
set -eu
IFS= read -r password < "$CREDENTIALS_DIRECTORY/password"
exec /opt/yohaku-rust-lab/bin/anytls-server --listen "0.0.0.0:$ANYTLS_PORT" \
    --password "$password" --cert "$CREDENTIALS_DIRECTORY/cert" \
    --key "$CREDENTIALS_DIRECTORY/key" --dns 1.1.1.1 --dns 9.9.9.9 --log-level warn
SH
chmod 0755 "$BASE/bin/run-anytls"
cat > "$WORK/$ANY_UNIT" <<UNIT
[Unit]
Description=Yohaku isolated AnyTLS Rust lab
After=network-online.target $GUARD_UNIT
Wants=network-online.target
BindsTo=$GUARD_UNIT
PartOf=$GUARD_UNIT
[Service]
Type=exec
User=$ANY_USER
Group=$ANY_USER
ExecStartPre=+/usr/sbin/nft list table inet $NFT_TABLE
UMask=0077
Environment=ANYTLS_PORT=$AP
LoadCredential=password:$BASE/config/anytls.password
LoadCredential=cert:$BASE/config/anytls.crt
LoadCredential=key:$BASE/config/anytls.key
ExecStart=$BASE/bin/run-anytls
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
Restart=on-failure
RestartSec=3
LimitNOFILE=65536
[Install]
WantedBy=multi-user.target
UNIT
cat > "$WORK/$SQ_UNIT" <<UNIT
[Unit]
Description=Yohaku isolated ShadowQUIC Rust lab
After=network-online.target $GUARD_UNIT
Wants=network-online.target
BindsTo=$GUARD_UNIT
PartOf=$GUARD_UNIT
[Service]
Type=exec
User=$SQ_USER
Group=$SQ_USER
BindReadOnlyPaths=$BASE/config/resolv.conf:/etc/resolv.conf
ExecStartPre=+/usr/sbin/nft list table inet $NFT_TABLE
UMask=0077
LoadCredential=config.yaml:$BASE/config/shadowquic.yaml
ExecStart=$BASE/bin/shadowquic --config %d/config.yaml
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
Restart=on-failure
RestartSec=3
LimitNOFILE=65536
[Install]
WantedBy=multi-user.target
UNIT
[[ $(systemctl show "$GUARD_UNIT" -p LoadState --value) == not-found ]] || fail 'Guard unit became occupied.'
(umask 022; set -C; cat "$WORK/$GUARD_UNIT" > "/etc/systemd/system/$GUARD_UNIT") || fail 'Cannot create guard unit.'
GUARD_CREATED=1
for unit in "$ANY_UNIT" "$SQ_UNIT"; do
    [[ $(systemctl show "$unit" -p LoadState --value) == not-found ]] || fail "Service name became occupied: $unit"
    (umask 022; set -C; cat "$WORK/$unit" > "/etc/systemd/system/$unit") || fail "Cannot create unit: $unit"
    NEW_UNITS+=("$unit")
done
systemctl daemon-reload
if nft list table inet "$NFT_TABLE" >/dev/null 2>&1; then fail 'Lab nftables table became occupied.'; fi
GUARD_ARMED=1
systemctl start "$GUARD_UNIT"
systemctl is-active --quiet "$GUARD_UNIT"
nft -nn list table inet "$NFT_TABLE" > "$WORK/guard.expected"
systemctl start "$ANY_UNIT" "$SQ_UNIT"
# Check listeners owned by the intended unit PIDs, not merely occupied ports.
python3 - "$AP" "$SP" "$ANY_UNIT" "$SQ_UNIT" <<'PY'
import re,subprocess,sys,time
ap,sp,au,su=sys.argv[1:]
for port,proto,unit in [(ap,'tcp',au),(sp,'udp',su)]:
    deadline=time.monotonic()+20
    while True:
        pid=subprocess.check_output(['systemctl','show','-p','MainPID','--value',unit],text=True).strip()
        rows=subprocess.check_output(['ss','-H','-ltnp' if proto=='tcp' else '-lunp'],text=True).splitlines()
        if pid!='0' and any(len(r.split())>=4 and r.split()[3].rsplit(':',1)[-1]==port and re.search(r'pid='+pid+r'[,)]',r) for r in rows): break
        if time.monotonic()>deadline: raise SystemExit(f'{unit} does not own {proto}/{port}.')
        time.sleep(.25)
PY
systemctl is-active --quiet "$ANY_UNIT"
systemctl is-active --quiet "$SQ_UNIT"
PHASE=interoperability
log 'Running local end-to-end tests using a separate Mihomo 1.19.34 process.'
# Direct baseline: only use a public HTTPS endpoint known reachable from this VPS.
PROBE=''
for url in https://www.gstatic.com/generate_204 https://example.com/ https://www.cloudflare.com/cdn-cgi/trace; do
    if curl --noproxy '*' -4fsS --connect-timeout 6 --max-time 12 -o /dev/null "$url"; then PROBE=$url; break; fi
done
[[ -n $PROBE ]] || fail 'No public HTTPS verification endpoint reachable directly from VPS.'
# Public DNS probe through each UDP relay (AnyTLS UoT or ShadowQUIC datagram).
cat > "$WORK/test-udp.py" <<'PY'
import secrets,socket,struct,sys
port=int(sys.argv[1])
def exact(s,n):
    out=b''
    while len(out)<n:
        b=s.recv(n-len(out))
        if not b: raise OSError('Unexpected SOCKS EOF')
        out+=b
    return out
def probe(resolver):
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as client, socket.create_connection(('127.0.0.1',port),timeout=6) as control:
        client.bind(('127.0.0.1',0)); client.settimeout(6); control.settimeout(6)
        control.sendall(b'\x05\x01\x00'); assert exact(control,2)==b'\x05\x00','SOCKS auth negotiation failed'
        control.sendall(b'\x05\x03\x00\x01'+bytes(6))
        h=exact(control,4); assert h[:3]==b'\x05\x00\x00','SOCKS UDP ASSOCIATE failed'
        if h[3]==1: host=socket.inet_ntoa(exact(control,4))
        elif h[3]==3: host=exact(control,exact(control,1)[0]).decode()
        else: raise OSError('Unexpected SOCKS relay address family')
        rp=struct.unpack('!H',exact(control,2))[0]
        assert host in ('0.0.0.0','127.0.0.1','localhost') and rp,'Non-loopback SOCKS relay'
        txid=secrets.randbelow(65536)
        q=struct.pack('!6H',txid,0x0100,1,0,0,0)+b'\x07example\x03com\x00\x00\x01\x00\x01'
        hdr=b'\x00\x00\x00\x01'+socket.inet_aton(resolver)+struct.pack('!H',53)
        client.connect(('127.0.0.1',rp)); client.send(hdr+q); data=client.recv(4096)
        assert len(data)>=22 and data[:10]==hdr,'Unexpected DNS source'
        ident,flags,qd,answers,_,_=struct.unpack('!6H',data[10:22])
        assert ident==txid and flags&0x8000 and not flags&15 and qd==1 and answers>0,'Invalid DNS response'
for resolver in ('1.1.1.1','9.9.9.9'):
    try: probe(resolver); print('UDP relay PASS'); break
    except (OSError,AssertionError,ValueError,struct.error) as exc: last=exc
else: raise SystemExit(f'UDP relay failed: {last}')
PY
mkdir -m 0700 "$WORK/sentinel"
printf 'yohaku-private-target-test\n' > "$WORK/sentinel/index.html"
SENTINEL_PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
python3 -m http.server "$SENTINEL_PORT" --bind 127.0.0.1 --directory "$WORK/sentinel" > "$WORK/sentinel.log" 2>&1 &
SENTINEL_PID=$!
for i in {1..15}; do
    if curl --noproxy '*' -fsS --max-time 2 "http://127.0.0.1:$SENTINEL_PORT/" > "$WORK/sentinel-response" 2>/dev/null; then break; fi
    sleep .2
done
grep -Fxq yohaku-private-target-test "$WORK/sentinel-response" || fail 'Local private-target test fixture failed.'
for user in "$ANY_USER" "$SQ_USER"; do
    if runuser -u "$user" -- curl --noproxy '*' -fsS --connect-timeout 3 --max-time 5 "http://127.0.0.1:$SENTINEL_PORT/" >/dev/null 2>&1; then fail "Lab egress guard failed for $user."; fi
done
for name in AnyTLS-Rust ShadowQUIC-Rust; do
    mkdir -m 0700 "$WORK/test-$name"
    read -r port badport < <(python3 - "$WORK" "$name" <<'PY'
import copy,json,pathlib,secrets,socket,sys
w=pathlib.Path(sys.argv[1]); name=sys.argv[2]
p=next(x for x in json.loads((w/'lab.json').read_text()) if x['name']==name)
p['server']='127.0.0.1'; bad=copy.deepcopy(p); bad['name']='BAD-'+name; bad['password']=secrets.token_hex(32)
with socket.socket() as a,socket.socket() as b:
    a.bind(('127.0.0.1',0)); b.bind(('127.0.0.1',0)); ports=[a.getsockname()[1],b.getsockname()[1]]
c={'allow-lan':False,'mode':'rule','log-level':'warning','ipv6':False,'tun':{'enable':False},'dns':{'enable':False},'proxies':[p,bad],
   'listeners':[{'name':'lab-test-'+str(i),'type':'mixed','listen':'127.0.0.1','port':port,'proxy':node['name'],'udp':True} for i,(port,node) in enumerate(zip(ports,[p,bad]))], 'rules':['MATCH,REJECT']}
(w/('test-'+name)/'config.yaml').write_text(json.dumps(c))
print(*ports)
PY
)
    [[ -n $port && -n $badport ]] || fail 'Unable to allocate local test ports.'
    "$WORK/mihomo" -t -d "$WORK/test-$name" -f "$WORK/test-$name/config.yaml" > "$WORK/$name-config.log" 2>&1 || fail "$name client configuration rejected."
    "$WORK/mihomo" -d "$WORK/test-$name" -f "$WORK/test-$name/config.yaml" > "$WORK/$name-run.log" 2>&1 &
    TEST_PID=$!
    python3 - "$port" "$badport" "$TEST_PID" <<'PY'
import os,socket,sys,time
p,q,pid=map(int,sys.argv[1:]); end=time.monotonic()+12
for port in (p,q):
    while True:
        os.kill(pid,0)
        try:
            with socket.create_connection(('127.0.0.1',port),timeout=.4): pass
            break
        except OSError:
            if time.monotonic()>end: raise SystemExit('Temporary client listener failed.')
            time.sleep(.2)
PY
    curl --noproxy '' --proxy "http://127.0.0.1:$port" -4fsS --connect-timeout 10 --max-time 35 --retry 1 -o /dev/null "$PROBE" || fail "$name authenticated HTTPS proxy test failed."
    log "$name authenticated HTTPS proxy PASS."
    if curl --noproxy '' --proxy "socks5h://127.0.0.1:$badport" -fsS --connect-timeout 5 --max-time 12 -o /dev/null "$PROBE" 2>/dev/null; then fail "$name accepted invalid credentials."; fi
    if curl --noproxy '' --proxy "socks5h://127.0.0.1:$port" -fsS --connect-timeout 5 --max-time 10 -o /dev/null "http://127.0.0.1:$SENTINEL_PORT/" 2>/dev/null; then fail "$name allowed private loopback target."; fi
    timeout 25 python3 "$WORK/test-udp.py" "$port" > "$WORK/$name-UDP.log" 2>&1 || fail "$name UDP relay test failed."
    log "$name UDP relay PASS."
    curl --noproxy '' --proxy "http://127.0.0.1:$port" -4fsS --connect-timeout 10 --max-time 35 -o /dev/null "$PROBE" || fail "$name final authenticated HTTPS test failed."
    stop_test
    log "$name negative authentication and private-target checks PASS."
done
[[ $(grep -c 'GET / HTTP/' "$WORK/sentinel.log") == 1 ]] || fail 'Unexpected request reached private-target sentinel.'
kill "$SENTINEL_PID"; wait "$SENTINEL_PID" 2>/dev/null || true; SENTINEL_PID=''
systemctl is-active --quiet "$ANY_UNIT"
systemctl is-active --quiet "$SQ_UNIT"
PHASE=guard-check
systemctl is-active --quiet "$GUARD_UNIT"
nft -nn list table inet "$NFT_TABLE" > "$WORK/guard.actual"
cmp -s "$WORK/guard.expected" "$WORK/guard.actual" || fail 'Lab-only egress guard changed during tests.'
PHASE=publish
# Preserve the original profile byte-for-byte, and publish without overwriting.
[[ $(sha256sum -- "$SRC" | cut -d ' ' -f 1) == "$SOURCE_SHA" ]] || fail 'Original profile changed during installation. Refusing to publish.'
[[ ! -e $OUT && ! -L $OUT ]] || fail 'Output path became occupied. No overwrite.'
STAGE=$(mktemp /root/.mihomo-pq-lab-client.XXXXXXXX)
install -m 0600 "$WORK/merged.yaml" "$STAGE"
ln -- "$STAGE" "$OUT"; OUT_CREATED=1
rm -f -- "$STAGE"; STAGE=''
systemctl enable "$ANY_UNIT" "$SQ_UNIT"
DONE=1
log 'SUCCESS: authenticated HTTPS, wrong-password rejection, private-target rejection, and UDP relay for both nodes passed locally.'
log "New profile: $OUT"
log "Original profile unchanged: $SRC"
log "New ports: TCP $AP, UDP $SP"
log 'Reliable: original choice plus AnyTLS-Rust (TCP transport, including UDP-over-TCP).'
log 'Datagram: original choice plus ShadowQUIC-Rust.'
log 'No existing proxy daemon, firewall table, sysctl, package, host DNS, TUN or routing rule was modified.'
log 'Public WAN reachability, actual FlClash core version and peak-hour performance are not established by the local checks.'
log 'If a provider or host ingress firewall is active, permit only the two new ports there; ingress firewall was not changed.'
log 'AnyTLS upstream accepts passwords as a process argument; use only on a trusted single-user VPS.'
