#!/usr/bin/env bash
# Private, authenticated Mihomo server for Debian 13 / FlClash RS.
# VLESS Encryption (ML-KEM-768 + X25519, 1-RTT) and Hysteria2 (QUIC).
# No third-party fallback. Never commit the generated client profile or keys.
set -Eeuo pipefail
umask 077
export LC_ALL=C
MIHOMO_VERSION=v1.19.34
SERVICE_NAME=mihomo-pq
CONF=/etc/mihomo-pq
STATE=/var/lib/mihomo-pq
BIN=/usr/local/libexec/mihomo-pq
CLIENT=/root/mihomo-pq-client.yaml
UNIT=/etc/systemd/system/mihomo-pq.service
FWUNIT=/etc/systemd/system/mihomo-pq-egress.service
HOOK=/etc/letsencrypt/renewal-hooks/deploy/mihomo-pq
DOMAIN= EMAIL= CF= CERT= KEY= CHECK=0 VALIDATE_ONLY=0
TMP= ARMED=0 TEST_PID= SENTINEL_PID=
log() { printf '[mihomo-pq] %s\n' "$*"; }
die() { printf '[mihomo-pq] ERROR: %s\n' "$*" >&2; exit 1; }
usage() {
  cat <<'HELP'
Usage (Debian 13, root):
  bash install.sh --domain proxy.example.com --email you@example.com
  bash install.sh --domain proxy.example.com --email you@example.com \
    --cloudflare-credentials /root/cloudflare.ini
  bash install.sh --domain proxy.example.com --cert /path/fullchain.pem --key /path/privkey.pem
  bash install.sh --validate-only --domain proxy.example.com --email you@example.com
  bash install.sh --check

Use a DNS-only A record pointing directly to this VPS; no AAAA for this IPv4 deployment.
Allow TCP/443 and UDP/443 in the provider/host firewall; HTTP-01 also needs TCP/80.
Cloudflare DNS-01 is optional and requires a restricted DNS-edit API token in a 0600 INI file.
The script does not flush the host firewall, alter SSH, or replace existing services.
Both protocols bind only to loopback during local tests, then to the verified public IPv4.
--validate-only runs the local tests, removes the service/configuration and never opens public proxy listeners.
It retains packages, the service account and any issued ACME certificate. HTTP-01 still requires TCP/80.
A successful install writes /root/mihomo-pq-client.yaml (secret, mode 0600).
The profile uses VLESS for general traffic and HY2 for UDP, with manual alternatives.
Enable TUN in FlClash RS separately, and verify DNS routing and no unintended direct access.
A hybrid-only QUIC probe checks server support; it does not enforce the TLS group on every client session.
Do not flush the dedicated nftables table while the service is running. --check detects changes,
but cannot prevent an external administrator or firewall manager from flushing rules. The script does not configure
provider ingress rules or a bandwidth quota. Do not use it for public or unapproved proxy access.
HELP
}
cleanup() {
  local rc=$?
  trap - EXIT
  set +e
  if [[ -n $TEST_PID ]]; then kill "$TEST_PID" 2>/dev/null; wait "$TEST_PID" 2>/dev/null; fi
  if [[ -n $SENTINEL_PID ]]; then kill "$SENTINEL_PID" 2>/dev/null; wait "$SENTINEL_PID" 2>/dev/null; fi
  if (( ARMED == 1 && (rc != 0 || VALIDATE_ONLY == 1) )); then
    if (( rc == 0 )); then
      log 'Validation-only completed; removing temporary service/configuration without opening public proxy listeners.'
    else
      log 'Installation failed; stopping and removing only the new service/configuration.'
    fi
    systemctl disable --now "$SERVICE_NAME.service" >/dev/null 2>&1
    # Do not remove the firewall while a server might still be running.
    if [[ -e $UNIT ]]; then
      systemctl daemon-reload >/dev/null 2>&1
      local active mainpid
      active=$(systemctl show -p ActiveState --value "$SERVICE_NAME.service" 2>/dev/null)
      mainpid=$(systemctl show -p MainPID --value "$SERVICE_NAME.service" 2>/dev/null)
      if [[ ! $active =~ ^(inactive|failed)$ || $mainpid != 0 ]]; then
        log 'Unable to confirm service stopped. Retaining firewall and configuration; stop the service manually.' >&2
        [[ -z $TMP ]] || rm -rf -- "$TMP"
        exit 1
      fi
    fi
    systemctl stop "$SERVICE_NAME-egress.service" >/dev/null 2>&1
    if nft list table inet mihomo_pq >/dev/null 2>&1; then
      nft delete table inet mihomo_pq || { log 'Failed to remove dedicated firewall table; preserving configuration.' >&2; [[ -z $TMP ]] || rm -rf -- "$TMP"; exit 1; }
    fi
    rm -f -- "$UNIT" "$FWUNIT" "$BIN" "$CLIENT" "$HOOK" || rc=1
    rm -rf -- "$CONF" "$STATE" || rc=1
    systemctl daemon-reload >/dev/null 2>&1 || rc=1
    log 'Packages, service account and any issued certificate are retained for a retry.'
  fi
  [[ -z $TMP ]] || rm -rf -- "$TMP"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
while (($#)); do
  case "$1" in
    --help|-h) usage; exit 0 ;;
    --check) CHECK=1; shift ;;
    --validate-only) VALIDATE_ONLY=1; shift ;;
    --domain|--email|--cloudflare-credentials|--cert|--key)
      (($# >= 2)) && [[ -n $2 && $2 != --* ]] || die "Missing value for $1"
      case "$1" in
        --domain) DOMAIN=$2 ;; --email) EMAIL=$2 ;; --cloudflare-credentials) CF=$2 ;;
        --cert) CERT=$2 ;; --key) KEY=$2 ;;
      esac
      shift 2 ;;
    *) die "Unknown option: $1" ;;
  esac
done
(( CHECK == 0 || VALIDATE_ONLY == 0 )) || die '--check and --validate-only cannot be combined.'
[[ $EUID == 0 ]] || die 'Run as root (sudo bash install.sh ...).'
[[ $(cat /proc/1/comm) == systemd ]] || die 'A running systemd host is required.'
# shellcheck disable=SC1091
( unset ID VERSION_ID; source /etc/os-release && [[ ${ID:-} == debian && ${VERSION_ID:-} == 13 ]] ) || die 'Only Debian 13 is supported.'
readonly MIHOMO_VERSION SERVICE_NAME
mkdir -p /run/lock
exec 9>/run/lock/mihomo-pq-install.lock
flock -n 9 || die 'Another install/check is running.'
TMP=$(mktemp -d /tmp/mihomo-pq.XXXXXXXX)
quic_result_ok() {
  local result=$1 rc=$2
  # Fresh QUIC connection, no PSK or saved session; -groups specifies the sole
  # allowed group. QUIC uses TLS 1.3, but OpenSSL 3.5 -brief prints QUICv1
  # instead of TLSv1.3 and may omit the negotiated TLS group entirely.
  [[ $rc == 0 ]] || return 1
  grep -Fxq 'CONNECTION ESTABLISHED' "$result" || return 1
  grep -Fxq 'Protocol version: QUICv1' "$result" || return 1
  grep -Fxq 'Verification: OK' "$result" || return 1
  # If a newer OpenSSL reports the group explicitly, reject any mismatch.
  awk '/^Negotiated TLS1\.3 group:/ && $0 != "Negotiated TLS1.3 group: X25519MLKEM768" {bad=1} END {exit bad}' "$result"
}
probe_quic() {
  local d=$1 addr=$2 result=$TMP/quic.log rc=0
  timeout 20 openssl s_client -quic -connect "$addr:443" -servername "$d" \
    -alpn h3 -groups X25519MLKEM768 -verify_hostname "$d" -verify_return_error \
    -CAfile /etc/ssl/certs/ca-certificates.crt -brief -no_ign_eof </dev/null >"$result" 2>&1 || rc=$?
  if ! quic_result_ok "$result" "$rc"; then
    cat "$result" >&2; die "Hybrid-only QUIC handshake not verified (exit $rc)."
  fi
  log 'QUIC probe verified trusted certificate with the sole offered group X25519MLKEM768.'
}
listeners_ok() {
  local pid addr=$1
  pid=$(systemctl show -p MainPID --value "$SERVICE_NAME.service")
  [[ $pid =~ ^[1-9][0-9]*$ ]] || return 1
  # Require exactly one TCP and one UDP listener on the intended IPv4, owned by this process.
  ss -H -ltnp '( sport = :443 )' | awk -v bind="$addr:443" -v pid="$pid" '
    {n++; if ($4==bind && index($0,"pid=" pid ",")) ok++} END{exit !(n==1 && ok==1)}' &&
    ss -H -lunp '( sport = :443 )' | awk -v bind="$addr:443" -v pid="$pid" '
    {n++; if ($4==bind && index($0,"pid=" pid ",")) ok++} END{exit !(n==1 && ok==1)}'
}
diagnose_listeners() {
  log 'Listener startup diagnostics (before rollback):' >&2
  systemctl show -p ActiveState -p SubState -p MainPID -p ExecMainStatus "$SERVICE_NAME.service" >&2 || true
  ss -H -ltnp '( sport = :443 )' >&2 || true
  ss -H -lunp '( sport = :443 )' >&2 || true
  journalctl -u "$SERVICE_NAME.service" -n 40 --no-pager -o short-precise >&2 || true
}
verify_guard() {
  [[ -s $CONF/egress.expected ]] || die 'Missing expected egress rules.'
  nft -nn list table inet mihomo_pq >"$TMP/egress-check" || die 'Egress table missing; stop the service.'
  cmp -s "$CONF/egress.expected" "$TMP/egress-check" || die 'Egress rules differ from the installed rules; stop the service.'
}
if (( CHECK )); then
  [[ -s $CONF/domain && -s $CONF/address && -x $BIN ]] || die 'Not installed or missing installation metadata.'
  systemctl is-active --quiet "$SERVICE_NAME.service" || die 'Mihomo is not active.'
  systemctl is-active --quiet "$SERVICE_NAME-egress.service" || die 'Egress guard is not active.'
  verify_guard
  listeners_ok "$(cat "$CONF/address")" || die 'Expected Mihomo-owned TCP/UDP listeners missing.'
  probe_quic "$(cat "$CONF/domain")" "$(cat "$CONF/address")"
  log 'Local checks passed; remote Concord/TUN and ISP reachability still require device testing.'
  exit 0
fi
if [[ -z $DOMAIN ]]; then [[ -t 0 ]] || { usage; die 'Specify --domain.'; }; read -rp 'DNS-only proxy domain: ' DOMAIN; fi
DOMAIN=${DOMAIN,,}
[[ $DOMAIN =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?\.[a-z]{2,63}$ && ${#DOMAIN} -le 253 && $DOMAIN != *..* ]] || die 'Invalid ASCII domain.'
if [[ -n $CERT || -n $KEY ]]; then
  [[ -f $CERT && -f $KEY && -z $CF && -z $EMAIL ]] || die 'Supply both --cert and --key, without ACME options.'
else
  if [[ -z $EMAIL ]]; then [[ -t 0 ]] || die 'Specify --email for ACME.'; read -rp 'ACME contact email: ' EMAIL; fi
  [[ $EMAIL =~ ^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$ ]] || die 'Invalid email.'
  if [[ -n $CF ]]; then [[ -f $CF && $(stat -c %a "$CF") == 600 && $(stat -c %u "$CF") == 0 ]] || die 'Cloudflare INI must be root-owned mode 0600.'; fi
fi
for p in "$CONF" "$STATE" "$BIN" "$CLIENT" "$UNIT" "$FWUNIT" "$HOOK"; do
  [[ ! -e $p && ! -L $p ]] || die "Existing path $p; refusing to overwrite."
done
for unit in "$SERVICE_NAME.service" "$SERVICE_NAME-egress.service"; do
  if systemctl cat "$unit" >/dev/null 2>&1; then die "Existing systemd unit $unit; refusing to replace it."; fi
done
case $(dpkg --print-architecture) in
  amd64) ASSET="mihomo-linux-amd64-v1-$MIHOMO_VERSION.gz"; SHA=0c07340a01408d033dda4088ea2a4c1e4d82aeed7b2f84f7c046e93b6ff3290c ;;
  arm64) ASSET="mihomo-linux-arm64-$MIHOMO_VERSION.gz"; SHA=daaf78a6240a282cdfd75bcbf98fe321f6bd52765cc29e79f344191198f0b50f ;;
  *) die 'Supported architectures: amd64 and arm64.' ;;
esac
log 'Installing prerequisites (no distribution upgrade).'
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-upgrade --no-install-recommends ca-certificates curl gzip openssl certbot nftables iproute2 python3 python3-yaml bind9-dnsutils util-linux
if [[ -n $CF ]]; then apt-get install -y --no-upgrade --no-install-recommends python3-certbot-dns-cloudflare; fi
[[ -z $(ss -H -ltn '( sport = :443 )') && -z $(ss -H -lun '( sport = :443 )') ]] || die 'TCP or UDP port 443 already in use.'
if nft list table inet mihomo_pq >/dev/null 2>&1; then die 'Existing mihomo_pq nftables table; refusing to replace it.'; fi
# A direct IPv4 address is required, not a CDN proxy or stale AAAA record.
dig +time=3 +tries=2 +short A "$DOMAIN" >"$TMP/a"
dig +time=3 +tries=2 +short AAAA "$DOMAIN" >"$TMP/aaaa"
ip -4 -o addr show scope global | awk '{split($4,a,"/"); print a[1]}' >"$TMP/local"
IP=$(python3 - "$TMP" <<'PY'
import ipaddress, pathlib, sys
p = pathlib.Path(sys.argv[1])
a = p.joinpath('a').read_text().split()
assert len(a) == 1, 'DNS must return exactly one direct A record'
addr = ipaddress.IPv4Address(a[0])
assert addr.is_global and not addr.is_multicast, 'A record must be public unicast IPv4'
assert a[0] in p.joinpath('local').read_text().split(), 'A record is not a local VPS address'
assert not p.joinpath('aaaa').read_text().strip(), 'Remove AAAA for this IPv4-only installation'
print(a[0])
PY
) || die 'DNS preflight failed.'
RELEASE_URL="https://github.com/MetaCubeX/mihomo/releases/download/$MIHOMO_VERSION/$ASSET"
[[ $RELEASE_URL =~ ^https://github\.com/MetaCubeX/mihomo/releases/download/v[0-9]+\.[0-9]+\.[0-9]+/mihomo-linux-[a-z0-9-]+-v[0-9]+\.[0-9]+\.[0-9]+\.gz$ ]] || die 'Invalid pinned release URL.'
log "Downloading $ASSET and verifying SHA-256."
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 --retry 3 --connect-timeout 15 --max-time 300 \
  "$RELEASE_URL" -o "$TMP/mihomo.gz" || die "Failed to download $RELEASE_URL"
printf '%s  %s\n' "$SHA" "$TMP/mihomo.gz" | sha256sum --check --status || die 'Release SHA-256 mismatch.'
gzip -dc "$TMP/mihomo.gz" >"$TMP/mihomo"
chmod 0755 "$TMP/mihomo"
"$TMP/mihomo" -v | grep -F "$MIHOMO_VERSION" || die 'Unexpected Mihomo version.'
# Obtain a trusted certificate. Never fall back to a self-signed certificate.
if [[ -z $CERT ]]; then
  LINEAGE="mihomo-pq-$DOMAIN"
  opts=(certonly --non-interactive --agree-tos --email "$EMAIL" --cert-name "$LINEAGE" -d "$DOMAIN" --keep-until-expiring)
  if [[ -n $CF ]]; then
    certbot "${opts[@]}" --dns-cloudflare --dns-cloudflare-credentials "$CF" --dns-cloudflare-propagation-seconds 60
  else
    [[ -z $(ss -H -ltn '( sport = :80 )') ]] || die 'TCP/80 in use; use DNS-01 or existing certificate.'
    certbot "${opts[@]}" --standalone --preferred-challenges http
  fi
  CERT="/etc/letsencrypt/live/$LINEAGE/fullchain.pem"; KEY="/etc/letsencrypt/live/$LINEAGE/privkey.pem"
fi
openssl x509 -in "$CERT" -noout -checkend 86400 >/dev/null || die 'Certificate expired or expires in less than one day.'
openssl verify -CAfile /etc/ssl/certs/ca-certificates.crt -untrusted "$CERT" -verify_hostname "$DOMAIN" "$CERT" >/dev/null || die 'Certificate hostname or chain verification failed.'
[[ $(openssl x509 -in "$CERT" -pubkey -noout | sha256sum) == $(openssl pkey -in "$KEY" -pubout | sha256sum) ]] || die 'Certificate/private-key mismatch.'
"$TMP/mihomo" generate vless-mlkem768 >"$TMP/keygen"
# Generate both peer configurations and random credentials locally. No credentials are printed.
python3 - "$TMP" "$DOMAIN" "$IP" <<'PY'
import base64, pathlib, re, secrets, sys, uuid, yaml
p, domain, ip = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3]
fields = dict(re.findall(r'^(Seed|Client):\s*([A-Za-z0-9_-]+={0,2})\s*$', p.joinpath('keygen').read_text(), re.M))
for field, size in [('Seed', 64), ('Client', 1184)]:
    v = fields.get(field, '')
    assert len(base64.urlsafe_b64decode(v + '=' * (-len(v) % 4))) == size, 'Unexpected key generator output'
    fields[field] = v.rstrip('=')
uid, password = str(uuid.uuid4()), secrets.token_hex(32)
blocked4 = ['0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16','172.16.0.0/12','192.0.0.0/24','192.0.2.0/24','192.88.99.0/24','192.168.0.0/16','198.18.0.0/15','198.51.100.0/24','203.0.113.0/24','224.0.0.0/3','168.63.129.16/32',ip+'/32']
server = {'mode':'rule','log-level':'warning','allow-lan':False,'ipv6':False,
          'dns':{'enable':True,'ipv6':False,'enhanced-mode':'redir-host','default-nameserver':['1.1.1.1','9.9.9.9'],'nameserver':['https://1.1.1.1/dns-query','https://9.9.9.9/dns-query']},
          'listeners':[{'name':'vless-pq','type':'vless','listen':ip,'port':443,'users':[{'username':'owner','uuid':uid}], 'decryption':'mlkem768x25519plus.native.0s.'+fields['Seed'],'allow-insecure':False},
                       {'name':'hy2-pq','type':'hysteria2','listen':ip,'port':443,'users':{'owner':password},'ignore-client-bandwidth':True,'bbr-profile':'standard','masquerade':'','alpn':['h3'],'certificate':'/etc/mihomo-pq/tls/fullchain.pem','private-key':'/etc/mihomo-pq/tls/privkey.pem'}],
          'rules':['DOMAIN,localhost,REJECT','DOMAIN-SUFFIX,local,REJECT','DST-PORT,25,REJECT']+['IP-CIDR,'+n+',REJECT' for n in blocked4]+['IP-CIDR6,::/0,REJECT','MATCH,DIRECT']}
vless={'name':'VLESS-PQ','type':'vless','server':ip,'port':443,'uuid':uid,'network':'tcp','tls':False,'udp':True,'packet-encoding':'xudp','encryption':'mlkem768x25519plus.native.1rtt.'+fields['Client']}
hy2={'name':'HY2-PQ','type':'hysteria2','server':ip,'port':443,'password':password,'sni':domain,'skip-cert-verify':False,'alpn':['h3'],'udp':True,'bbr-profile':'standard'}
client={'mode':'rule','log-level':'warning','allow-lan':False,'ipv6':False,'mixed-port':7890,
        'dns':{'enable':True,'ipv6':False,'enhanced-mode':'fake-ip','fake-ip-range':'198.18.0.1/16',
               'nameserver':['https://1.1.1.1/dns-query#Reliable','https://9.9.9.9/dns-query#Reliable'],
               'default-nameserver':['https://1.1.1.1/dns-query','https://9.9.9.9/dns-query'],
               'proxy-server-nameserver':['https://1.1.1.1/dns-query','https://9.9.9.9/dns-query']},
        'proxies':[vless,hy2],
        'proxy-groups':[{'name':'Reliable','type':'select','empty-fallback':'REJECT','proxies':['VLESS-PQ','HY2-PQ']},
                        {'name':'Datagram','type':'select','empty-fallback':'REJECT','proxies':['HY2-PQ','VLESS-PQ']}],
        'rules':['NETWORK,udp,Datagram','MATCH,Reliable']}
# A separate, loopback-only client tests the actual pinned binary and both authenticators.
nodes=[dict(vless,server='127.0.0.1'),dict(hy2,server='127.0.0.1'),dict(vless,name='BAD-VLESS',server='127.0.0.1',uuid=str(uuid.uuid4())),dict(hy2,name='BAD-HY2',server='127.0.0.1',password=secrets.token_hex(32))]
test={'mode':'rule','log-level':'warning','ipv6':False,'allow-lan':False,'proxies':nodes,'listeners':[{'name':'test-'+str(i),'type':'mixed','listen':'127.0.0.1','port':17891+i,'proxy':n['name'],'udp':True} for i,n in enumerate(nodes)],'rules':['MATCH,REJECT']}
stage = dict(server, listeners=[dict(x, listen='127.0.0.1') for x in server['listeners']])
stage['log-level'] = 'info'
for name, obj in [('server.yaml',server),('stage.yaml',stage),('client.yaml',client),('test.yaml',test)]:
    p.joinpath(name).write_text(yaml.safe_dump(obj,sort_keys=False))
p.joinpath('blocked4').write_text(', '.join(blocked4))
PY
log 'Installing isolated service and egress guard.'
getent passwd "$SERVICE_NAME" >/dev/null || useradd --system --user-group --home-dir /var/lib/mihomo-pq --shell /usr/sbin/nologin "$SERVICE_NAME"
SUID=$(id -u "$SERVICE_NAME")
[[ $SUID -gt 0 && $SUID -lt 1000 && $(id -gn "$SERVICE_NAME") == "$SERVICE_NAME" ]] || die 'Invalid service account.'
IFS=: read -r _ _ _ _ _ service_home service_shell < <(getent passwd "$SERVICE_NAME")
[[ $service_home == "$STATE" && $service_shell == /usr/sbin/nologin ]] || die 'Existing service account is incompatible.'
ARMED=1
install -d -m 0755 /usr/local/libexec
install -m 0755 "$TMP/mihomo" "$BIN"
install -d -m 0750 -o root -g "$SERVICE_NAME" "$CONF" "$CONF/tls"
install -m 0640 -o root -g "$SERVICE_NAME" "$CERT" "$CONF/tls/fullchain.pem"
install -m 0640 -o root -g "$SERVICE_NAME" "$KEY" "$CONF/tls/privkey.pem"
install -m 0640 -o root -g "$SERVICE_NAME" "$TMP/stage.yaml" "$CONF/config.yaml"
install -m 0640 -o root -g "$SERVICE_NAME" "$TMP/server.yaml" "$CONF/config.public.yaml"
printf '%s\n' "$DOMAIN" >"$CONF/domain"
printf '%s\n' "$IP" >"$CONF/address"
cat >"$CONF/egress.nft" <<NFT
# Only this service UID; never flush the host ruleset.
table inet mihomo_pq
flush table inet mihomo_pq
table inet mihomo_pq {
  chain output {
    type filter hook output priority filter; policy accept;
    meta skuid $SUID ct state established,related accept
    meta skuid $SUID fib daddr type local reject
    meta skuid $SUID ip daddr { $(cat "$TMP/blocked4") } reject
    meta skuid $SUID meta nfproto ipv6 reject
    meta skuid $SUID tcp dport 25 reject
    meta skuid $SUID udp dport 25 reject
  }
}
NFT
nft -c -f "$CONF/egress.nft" || die 'Egress firewall syntax or kernel support check failed.'
cat >"$FWUNIT" <<'UNITFILE'
[Unit]
Description=Mihomo PQ dedicated egress guard
After=nftables.service
Before=mihomo-pq.service
PartOf=nftables.service
ReloadPropagatedFrom=nftables.service
[Service]
Type=oneshot
ExecStart=/usr/sbin/nft -f /etc/mihomo-pq/egress.nft
ExecReload=/usr/sbin/nft -f /etc/mihomo-pq/egress.nft
RemainAfterExit=yes
UNITFILE
cat >"$UNIT" <<'UNITFILE'
[Unit]
Description=Mihomo private PQ proxy
Wants=network-online.target
After=network-online.target mihomo-pq-egress.service
BindsTo=mihomo-pq-egress.service
PartOf=mihomo-pq-egress.service
[Service]
Type=simple
User=mihomo-pq
Group=mihomo-pq
# Mihomo v1.19.34 validates certificate file paths when creating listeners.
# Allow only the dedicated certificate directory outside the state directory.
Environment=SAFE_PATHS=/etc/mihomo-pq/tls
Environment=SKIP_SAFE_PATH_CHECK=false
StateDirectory=mihomo-pq
StateDirectoryMode=0700
ExecStartPre=+/usr/sbin/nft -f /etc/mihomo-pq/egress.nft
ExecStartPre=/usr/local/libexec/mihomo-pq -t -d /var/lib/mihomo-pq -f /etc/mihomo-pq/config.yaml
ExecStart=/usr/local/libexec/mihomo-pq -d /var/lib/mihomo-pq -f /etc/mihomo-pq/config.yaml
Restart=on-failure
RestartSec=3
UMask=0077
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
LimitNOFILE=8192
TasksMax=256
[Install]
WantedBy=multi-user.target
UNITFILE
chmod 0644 "$UNIT" "$FWUNIT"
install -d -m 0700 -o "$SERVICE_NAME" -g "$SERVICE_NAME" /var/lib/mihomo-pq
runuser -u "$SERVICE_NAME" -- env SAFE_PATHS="$CONF/tls" SKIP_SAFE_PATH_CHECK=false "$BIN" -t -d /var/lib/mihomo-pq -f "$CONF/config.yaml" || die 'Loopback server configuration rejected.'
runuser -u "$SERVICE_NAME" -- env SAFE_PATHS="$CONF/tls" SKIP_SAFE_PATH_CHECK=false "$BIN" -t -d /var/lib/mihomo-pq -f "$CONF/config.public.yaml" || die 'Public server configuration rejected.'
mkdir -m 0700 "$TMP/client-state" "$TMP/test-state"
"$BIN" -t -d "$TMP/client-state" -f "$TMP/client.yaml" || die 'Client configuration rejected by Mihomo.'
"$BIN" -t -d "$TMP/test-state" -f "$TMP/test.yaml" || die 'Local test configuration rejected.'
systemctl daemon-reload
systemctl start "$SERVICE_NAME-egress.service"
nft -nn list table inet mihomo_pq >"$CONF/egress.expected" || die 'Cannot capture installed guard.'
[[ -s $CONF/egress.expected ]] || die 'Empty egress rules.'
log 'Starting loopback-only validation; public proxy listeners remain closed.'
systemctl start "$SERVICE_NAME.service" || { diagnose_listeners; die 'Service startup failed.'; }
for _ in {1..20}; do
  if listeners_ok 127.0.0.1; then break; fi
  sleep 1
done
systemctl is-active --quiet "$SERVICE_NAME.service" || { diagnose_listeners; die 'Server startup failed.'; }
listeners_ok 127.0.0.1 || { diagnose_listeners; die 'Expected loopback-only Mihomo listeners did not start.'; }
verify_guard
probe_quic "$DOMAIN" 127.0.0.1
log 'Testing real local authenticated connections and rejected credentials.'
for port in 17891 17892 17893 17894; do
  [[ -z $(ss -H -ltn "( sport = :$port )") && -z $(ss -H -lun "( sport = :$port )") ]] || die "Local test port $port is occupied."
done
"$BIN" -d "$TMP/test-state" -f "$TMP/test.yaml" >"$TMP/client.log" 2>&1 &
TEST_PID=$!
for _ in {1..15}; do
  kill -0 "$TEST_PID" 2>/dev/null || die 'Local client exited.'
  [[ -n $(ss -H -ltn '( sport = :17894 )') ]] && break
  sleep 1
done
for port in 17891 17892 17893 17894; do
  [[ -n $(ss -H -ltn "( sport = :$port )") ]] || die "Local mixed test listener $port failed."
done
for port in 17891 17892; do
  curl --noproxy '' --proxy "http://127.0.0.1:$port" --fail --silent --show-error --connect-timeout 10 --max-time 30 https://example.com/ >/dev/null || die "Authenticated TCP relay test failed on $port."
done
for port in 17893 17894; do
  if curl --noproxy '' --proxy "socks5h://127.0.0.1:$port" --silent --connect-timeout 5 --max-time 10 https://example.com/ >/dev/null 2>&1; then die "Invalid credentials accepted on $port."; fi
done
log 'Checking that authenticated users cannot reach a local service.'
[[ -z $(ss -H -ltn '( sport = :17901 )') ]] || die 'Local guard test port 17901 is occupied.'
mkdir -m 0700 "$TMP/sentinel"
printf '%s\n' 'mihomo-private-target-test' >"$TMP/sentinel/index.html"
python3 -m http.server 17901 --bind 127.0.0.1 --directory "$TMP/sentinel" >"$TMP/sentinel.log" 2>&1 &
SENTINEL_PID=$!
for _ in {1..10}; do
  if curl --noproxy '*' --fail --silent --max-time 2 http://127.0.0.1:17901/ >"$TMP/sentinel-response"; then break; fi
  sleep 1
done
grep -Fxq 'mihomo-private-target-test' "$TMP/sentinel-response" || die 'Private target test fixture failed.'
if runuser -u "$SERVICE_NAME" -- curl --noproxy '*' --silent --connect-timeout 3 --max-time 5 http://127.0.0.1:17901/ >/dev/null 2>&1; then
  die 'Kernel egress guard allowed a new service-UID connection to loopback.'
fi
for port in 17891 17892; do
  if curl --noproxy '' --proxy "socks5h://127.0.0.1:$port" --silent --connect-timeout 5 --max-time 10 http://127.0.0.1:17901/ >/dev/null 2>&1; then die "Private target accepted on $port."; fi
done
[[ $(grep -c 'GET / HTTP/' "$TMP/sentinel.log") == 1 ]] || die 'Unexpected request reached private sentinel.'
kill "$SENTINEL_PID"; wait "$SENTINEL_PID" || true; SENTINEL_PID=
log 'Testing real UDP relay over both encrypted protocols.'
python3 - <<'PYUDP'
import secrets, socket, struct

def read_exact(s, n):
    buf = b''
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise OSError('SOCKS control connection closed')
        buf += chunk
    return buf

def dns_test(port, resolver):
    with socket.create_connection(('127.0.0.1', port), timeout=8) as ctl:
        ctl.sendall(b'\x05\x01\x00')
        if read_exact(ctl, 2) != b'\x05\x00':
            raise OSError('SOCKS authentication negotiation failed')
        ctl.sendall(b'\x05\x03\x00\x01' + bytes(6))
        ver, rep, reserved, atyp = read_exact(ctl, 4)
        if (ver, rep, reserved) != (5, 0, 0):
            raise OSError('SOCKS UDP ASSOCIATE rejected')
        if atyp == 1:
            host = socket.inet_ntoa(read_exact(ctl, 4))
        elif atyp == 3:
            host = read_exact(ctl, read_exact(ctl, 1)[0]).decode('ascii')
        elif atyp == 4:
            host = socket.inet_ntop(socket.AF_INET6, read_exact(ctl, 16))
        else:
            raise OSError('Unsupported SOCKS address type')
        relay_port = struct.unpack('!H', read_exact(ctl, 2))[0]
        if host not in ('0.0.0.0', '127.0.0.1', 'localhost') or not relay_port:
            raise OSError('Unexpected non-loopback test relay')
        txid = secrets.randbelow(65536)
        query = struct.pack('!6H', txid, 0x0100, 1, 0, 0, 0) + b'\x07example\x03com\x00\x00\x01\x00\x01'
        datagram = b'\x00\x00\x00\x01' + socket.inet_aton(resolver) + struct.pack('!H', 53) + query
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(8)
            udp.connect(('127.0.0.1', relay_port))
            udp.send(datagram)
            reply = udp.recv(4096)
        if len(reply) < 22 or reply[:4] != b'\x00\x00\x00\x01':
            raise OSError('Invalid SOCKS UDP reply')
        if reply[4:10] != socket.inet_aton(resolver) + struct.pack('!H', 53):
            raise OSError('Unexpected DNS source')
        ident, flags, qd, answers, _, _ = struct.unpack('!6H', reply[10:22])
        if ident != txid or not flags & 0x8000 or flags & 0x000f or qd != 1 or answers < 1:
            raise OSError('Invalid DNS response')

for port in (17891, 17892):
    for resolver in ('1.1.1.1', '9.9.9.9'):
        try:
            dns_test(port, resolver)
            print(f'UDP relay passed on {port}')
            break
        except (OSError, ValueError, struct.error) as exc:
            last = exc
    else:
        raise SystemExit(f'UDP relay failed on {port}: {last}')
# Bad credentials must not return a usable DNS response via the UDP relay either.
for port in (17893, 17894):
    try:
        dns_test(port, '1.1.1.1')
    except (OSError, ValueError, struct.error):
        pass
    else:
        raise SystemExit(f'Invalid credentials accepted for UDP on {port}')
PYUDP
# Repeat the positive TCP checks after negative and UDP tests; a dead listener is not a pass.
for port in 17891 17892; do
  curl --noproxy '' --proxy "http://127.0.0.1:$port" --fail --silent --show-error --connect-timeout 10 --max-time 30 https://example.com/ >/dev/null || die "Final authenticated TCP relay test failed on $port."
done
kill "$TEST_PID"; wait "$TEST_PID" || true; TEST_PID=
verify_guard
if (( VALIDATE_ONLY )); then
  log 'Local protocol, authentication, private-target and hybrid QUIC checks passed.'
  log 'Validation-only: no public proxy service or client profile will be left behind.'
  exit 0
fi
log 'Local validation passed; activating the public IPv4 listeners.'
systemctl stop "$SERVICE_NAME.service"
mv -f "$CONF/config.public.yaml" "$CONF/config.yaml"
systemctl start "$SERVICE_NAME.service" || { diagnose_listeners; die 'Service startup failed.'; }
for _ in {1..20}; do
  if listeners_ok "$IP"; then break; fi
  sleep 1
done
systemctl is-active --quiet "$SERVICE_NAME.service" || { diagnose_listeners; die 'Public server startup failed.'; }
listeners_ok "$IP" || { diagnose_listeners; die 'Expected public IPv4 listeners did not start.'; }
verify_guard
probe_quic "$DOMAIN" "$IP"
# Renew only the selected ACME lineage. For external certificates, replace both files and restart manually.
if [[ -n ${LINEAGE:-} ]]; then
  install -d -m 0755 /etc/letsencrypt/renewal-hooks/deploy
  {
    printf '%s\n' '#!/bin/bash' 'set -euo pipefail' 'umask 077'
    declare -f quic_result_ok
    cat <<'RENEW'
conf=/etc/mihomo-pq
[[ -r $conf/domain && -r $conf/address ]] || exit 0
domain=$(cat "$conf/domain")
addr=$(cat "$conf/address")
[[ ${RENEWED_LINEAGE:-} == "/etc/letsencrypt/live/mihomo-pq-$domain" ]] || exit 0
openssl verify -CAfile /etc/ssl/certs/ca-certificates.crt -untrusted "$RENEWED_LINEAGE/fullchain.pem" -verify_hostname "$domain" "$RENEWED_LINEAGE/fullchain.pem" >/dev/null
openssl x509 -in "$RENEWED_LINEAGE/fullchain.pem" -noout -checkend 86400 >/dev/null
[[ $(openssl x509 -in "$RENEWED_LINEAGE/fullchain.pem" -pubkey -noout | sha256sum) == $(openssl pkey -in "$RENEWED_LINEAGE/privkey.pem" -pubout | sha256sum) ]]
tmp=$(mktemp -d "$conf/tls/.renew.XXXXXXXX")
changed=0
finish() {
  rc=$?
  trap - EXIT
  if (( rc != 0 && changed == 1 )); then
    mv -f "$tmp/old-cert" "$conf/tls/fullchain.pem"
    mv -f "$tmp/old-key" "$conf/tls/privkey.pem"
    if [[ $was_active == 1 ]]; then systemctl restart mihomo-pq.service || true; fi
  fi
  rm -rf -- "$tmp"
  exit "$rc"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
was_active=0
if systemctl is-active --quiet mihomo-pq.service; then was_active=1; fi
cp -p "$conf/tls/fullchain.pem" "$tmp/old-cert"
cp -p "$conf/tls/privkey.pem" "$tmp/old-key"
install -m 0640 -o root -g mihomo-pq "$RENEWED_LINEAGE/fullchain.pem" "$tmp/new-cert"
install -m 0640 -o root -g mihomo-pq "$RENEWED_LINEAGE/privkey.pem" "$tmp/new-key"
changed=1
mv -f "$tmp/new-cert" "$conf/tls/fullchain.pem"
mv -f "$tmp/new-key" "$conf/tls/privkey.pem"
if [[ $was_active == 1 ]]; then
  systemctl restart mihomo-pq.service
  sleep 2
  systemctl is-active --quiet mihomo-pq.service
  rc=0
  timeout 20 openssl s_client -quic -connect "$addr:443" -servername "$domain" \
    -alpn h3 -groups X25519MLKEM768 -verify_hostname "$domain" -verify_return_error \
    -CAfile /etc/ssl/certs/ca-certificates.crt -brief -no_ign_eof </dev/null >"$tmp/probe.log" 2>&1 || rc=$?
  quic_result_ok "$tmp/probe.log" "$rc" || { cat "$tmp/probe.log" >&2; exit 1; }
fi
changed=0
RENEW
  } >"$HOOK"
  chmod 0750 "$HOOK"
  systemctl enable --now certbot.timer
fi
install -m 0600 -o root -g root "$TMP/client.yaml" "$CLIENT"
systemctl enable "$SERVICE_NAME.service"
ARMED=0
log 'Installation and local TCP, UDP, authentication, private-target and QUIC checks passed.'
log "Private FlClash RS profile: $CLIENT (copy via SSH/SCP; never publish)."
log 'Verify the actual Concord client, negotiated group, DNS and remote reachability before routine use. A local Mihomo peer test is not a Concord interop test.'
log 'Host-wide TCP congestion control was deliberately left unchanged; inspect with sysctl net.ipv4.tcp_congestion_control.'
