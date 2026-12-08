#!/usr/bin/env python3
"""Private Naïve H2 + SS2022 UDP on Debian 13. Run "install" as root."""
import argparse
import base64
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time

NAME = "yohaku-proxy"
UNIT = NAME + ".service"
ROOT = Path("/etc") / NAME
CURRENT = ROOT / "current"
OWNER = ROOT / "installer-v1"
APP = Path("/usr/local/lib") / NAME
BIN = APP / "sing-box"
UNIT_FILE = Path("/etc/systemd/system") / UNIT
LE = Path("/etc/letsencrypt")
CERT = LE / "live" / NAME
HOOK = LE / "renewal-hooks/deploy" / ("80-" + NAME)
NFTCONF = Path("/etc/nftables.conf")
INCLUDE = f'include "{CURRENT}/egress.nft" # {NAME}'
TABLE = "yohaku_proxy"
CREDS = Path("/run/credentials") / UNIT
SHA = "8c1ccdcbf110c1e104a6bd9a10832497a09739d5"
GO = "go1.26.11"
METHOD = "2022-blake3-aes-128-gcm"
BLOCK4 = ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
          "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
          "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4")
BLOCK6 = ("2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20")
SYSTEMD = f"""[Unit]
Description=Yohaku private Naive H2 and Shadowsocks 2022 UDP
After=network-online.target nftables.service
Wants=network-online.target
PartOf=nftables.service

[Service]
Type=exec
User={NAME}
Group={NAME}
LoadCredential=server.json:{CURRENT}/server.json
LoadCredential=chain.pem:{CERT}/fullchain.pem
LoadCredential=key.pem:{CERT}/privkey.pem
ExecStartPre=+/usr/sbin/nft -f {CURRENT}/egress.nft
ExecStartPre={BIN} check -c %d/server.json
ExecStart={BIN} run -c %d/server.json
Restart=on-failure
RestartSec=3s
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
LimitNOFILE=65536
TasksMax=512
UMask=0077

[Install]
WantedBy=multi-user.target
"""
RENEW = f"""#!/bin/sh
set -eu
[ "${{RENEWED_LINEAGE:-}}" = "{CERT}" ] || exit 0
if /usr/bin/systemctl is-active --quiet {UNIT}; then
    /usr/bin/systemctl restart {UNIT}
fi
"""


def fail(message):
    raise ValueError(message)


def run(*args, **kw):
    return subprocess.run([str(a) for a in args], check=True, **kw)


def output(*args, **kw):
    return run(*args, stdout=subprocess.PIPE, text=True, **kw).stdout.strip()


def atomic(path, data, mode=0o600):
    if isinstance(data, str):
        data = data.encode()
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            os.fchmod(f.fileno(), mode)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def write_json(path, value):
    atomic(path, json.dumps(value, indent=2) + "\n")


def ports(value):
    """Return non-overlapping numeric intervals, shared by nft and sing-box."""
    intervals = []
    for item in value.split(","):
        if not re.fullmatch(r"[0-9]{1,5}(?:-[0-9]{1,5})?", item):
            fail("端口格式示例：80,443,8000-8100")
        nums = [int(x) for x in item.split("-")]
        lo, hi = nums[0], nums[-1]
        if not 1 <= lo <= hi <= 65535:
            fail("端口须在 1 至 65535 之间。")
        intervals.append((lo, hi))
    result = []
    for lo, hi in sorted(intervals):
        if result and lo <= result[-1][1] + 1:
            result[-1] = (result[-1][0], max(hi, result[-1][1]))
        else:
            result.append((lo, hi))
    return result


def device_name(value):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}", value):
        fail("设备名限 1 至 32 个英文字母、数字、下划线或短横线，首位须为字母或数字。")
    return value


def domain_name(value):
    value = value.strip().lower().rstrip(".")
    labels = value.split(".")
    if (len(value) > 253 or len(labels) < 2 or labels[-1].isdigit()
            or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x) for x in labels)):
        fail("请输入完整的公网域名，国际域名请用 Punycode。")
    return value


def endpoints(domain):
    addresses = {ipaddress.ip_address(a[4][0]) for a in socket.getaddrinfo(
        domain, 443, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM)}
    if not addresses or any(not a.is_global or a.is_multicast for a in addresses):
        fail("域名的 A/AAAA 必须直接指向 VPS 的公网地址。")
    return [str(a) for a in sorted(addresses, key=lambda a: (a.version, int(a)))]


def psk():
    return base64.b64encode(secrets.token_bytes(16)).decode()


def new_device():
    return {"naive": secrets.token_urlsafe(32), "ss": psk()}


def doh(addr, detour=None):
    result = {"type": "https", "tag": "resolver", "server": addr,
              "tls": {"enabled": True, "server_name": "cloudflare-dns.com"}}
    if detour:
        result["detour"] = detour
    return {"servers": [result], "final": "resolver"}


def allow_rule(inbound, network, ranges):
    rule = {"inbound": inbound, "network": network, "action": "route", "outbound": "public"}
    singles = [a for a, b in ranges if a == b]
    intervals = [f"{a}:{b}" for a, b in ranges if a != b]
    if singles:
        rule["port"] = singles
    if intervals:
        rule["port_range"] = intervals
    return rule


def server_config(s, certdir=CREDS):
    users = s["devices"]
    if not users:
        fail("空用户配置不能启动代理。")
    bind = s["listen"]
    listeners = [
        {"type": "naive", "tag": "naive-in", "listen": bind, "listen_port": 443, "network": "tcp",
         "users": [{"username": n, "password": u["naive"]} for n, u in users.items()],
         "tls": {"enabled": True, "min_version": "1.3", "alpn": ["h2"],
                 "certificate_path": str(certdir / "chain.pem"), "key_path": str(certdir / "key.pem")}},
        {"type": "shadowsocks", "tag": "ss-in", "listen": bind, "listen_port": 443, "network": "udp",
         "method": METHOD, "password": s["identity"], "users": [
             {"name": n, "password": u["ss"]} for n, u in users.items()]},
    ]
    own_ips = [f"{ip}/{ipaddress.ip_address(ip).max_prefixlen}" for ip in s["addresses"]]
    rules = [{"inbound": "naive-in", "network": "udp", "action": "reject"},
             {"action": "resolve", "server": "resolver"}, {"ip_is_private": True, "action": "reject"},
             {"ip_cidr": [*BLOCK4, *BLOCK6, *own_ips], "action": "reject"},
             allow_rule("naive-in", "tcp", ports(s["tcp_ports"])),
             allow_rule("ss-in", "udp", ports(s["udp_ports"])), {"action": "reject"}]
    return {"log": {"level": "warn"}, "dns": doh(s["dns_ip"]), "inbounds": listeners,
            "outbounds": [{"tag": "public", "type": "direct"}],
            "route": {"default_domain_resolver": "resolver", "rules": rules}}


def client_config(s, name):
    u = s["devices"][name]
    common = {"server": s["addresses"][0], "server_port": 443}
    return {"log": {"level": "warn"}, "dns": doh(s["dns_ip"], "naive"),
            "inbounds": [{"type": "mixed", "tag": "local", "listen": "127.0.0.1", "listen_port": 2080}],
            "outbounds": [
                {"type": "naive", "tag": "naive", **common, "username": name, "password": u["naive"],
                 "tls": {"enabled": True, "server_name": s["domain"]}},
                {"type": "shadowsocks", "tag": "ss-udp", **common, "method": METHOD,
                 "password": s["identity"] + ":" + u["ss"]}],
            "route": {"default_domain_resolver": "resolver",
                      "rules": [{"network": "udp", "action": "route", "outbound": "ss-udp"}],
                      "final": "naive"}}


def nft_rules(s, uid):
    def group(items):
        return "{ " + ", ".join(items) + " }"
    def portset(key):
        return group(str(a) if a == b else f"{a}-{b}" for a, b in ports(s[key]))
    lines = [f"destroy table inet {TABLE}", f"table inet {TABLE} {{", " chain private_egress {",
             "  ct direction reply tcp sport 443 return", "  ct direction reply udp sport 443 return",
             "  fib daddr type local drop", f"  ip daddr {group(BLOCK4)} drop",
             "  ip6 daddr != 2000::/3 drop", f"  ip6 daddr {group(BLOCK6)} drop"]
    for family, prefix in [(4, "ip"), (6, "ip6")]:
        ips = [str(a) for value in s["addresses"] if (a := ipaddress.ip_address(value)).version == family]
        if ips:
            lines.append(f"  {prefix} daddr {group(ips)} drop")
    dns = ipaddress.ip_address(s["dns_ip"])
    lines += [f"  {'ip' if dns.version == 4 else 'ip6'} daddr {dns} tcp dport 443 return",
              f"  tcp dport {portset('tcp_ports')} return", f"  udp dport {portset('udp_ports')} return",
              "  counter drop", " }", " chain output {", "  type filter hook output priority filter; policy accept;",
              f"  meta skuid {int(uid)} jump private_egress", " }", "}"]
    return "\n".join(lines) + "\n"


def edit_include(enable):
    if NFTCONF.is_symlink():
        fail("nftables.conf 是符号链接，请先核对防火墙管理方式。")
    old = NFTCONF.read_bytes()
    line = INCLUDE.encode()
    if enable and line not in old.splitlines():
        atomic(NFTCONF, old + (b"" if old.endswith(b"\n") else b"\n") + line + b"\n",
               NFTCONF.stat().st_mode & 0o777)
    elif not enable and line in old.splitlines():
        atomic(NFTCONF, b"".join(x for x in old.splitlines(keepends=True) if x.rstrip(b"\r\n") != line),
               NFTCONF.stat().st_mode & 0o777)


def ensure_owner():
    if not OWNER.is_file():
        reserved = [ROOT, APP, UNIT_FILE, HOOK, CERT, LE / "renewal" / (NAME + ".conf"), LE / "archive" / NAME]
        for p in reserved:
            if p.exists() or p.is_symlink():
                fail(f"已有同名路径，停止以保护现有配置：{p}")
        try:
            pwd.getpwnam(NAME)
        except KeyError:
            pass
        else:
            fail("已有同名系统账户。")
        if TABLE in output("nft", "list", "tables").split():
            fail("已有同名 nftables 表。")
        ROOT.mkdir(mode=0o700)
        atomic(OWNER, "installer-v1\n")
    if OWNER.read_text() != "installer-v1\n":
        fail("无法确认安装目录的所有权。")
    try:
        account = pwd.getpwnam(NAME)
    except KeyError:
        run("useradd", "--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent",
            "--shell", "/usr/sbin/nologin", NAME)
        account = pwd.getpwnam(NAME)
    if account.pw_dir != "/nonexistent" or account.pw_shell != "/usr/sbin/nologin" or account.pw_uid == 0:
        fail("系统账户属性与安装记录不符。")
    APP.mkdir(mode=0o755, exist_ok=True)
    APP.chmod(0o755)
    return account


BUILD_SH = r"""
set -eu
export HOME
HOME=$(mktemp -d /var/tmp/yohaku-build.XXXXXX)
export GOTMPDIR="$HOME"
cd "$HOME"
git init -q src
cd src
git fetch -q --depth=1 https://github.com/SagerNet/sing-box.git "$1"
test "$(git rev-parse FETCH_HEAD)" = "$1"
git checkout -q --detach "$1"
go build -mod=readonly -buildvcs=true -p=1 -trimpath -tags=badlinkname,tfogo_checklinkname0 \
    -ldflags="-s -w -checklinkname=0 -X github.com/sagernet/sing-box/constant.Version=$2" \
    -o "$HOME/sing-box" ./cmd/sing-box
go version -m "$HOME/sing-box" | grep -Fq "vcs.revision=$1"
cat "$HOME/sing-box"
"""


def build():
    digest = APP / ("sha256-" + SHA)
    if BIN.is_file() and digest.is_file():
        with BIN.open("rb") as binary:
            if hashlib.file_digest(binary, "sha256").hexdigest() == digest.read_text().strip():
                return
    # The transient unprivileged build account never shares credentials with the service.
    with tempfile.NamedTemporaryFile(dir=APP, delete=False) as artifact:
        new = Path(artifact.name)
    try:
        with new.open("wb") as artifact:
            run("systemd-run", "--service-type=exec", "--quiet", "--pipe", "--wait", "--collect",
                "--expand-environment=no", "-p", "DynamicUser=yes", "-p", "PrivateTmp=yes",
                "-p", "ProtectHome=yes", "-p", "NoNewPrivileges=yes", "/usr/bin/env", "-i",
                "PATH=/usr/bin:/bin", "GIT_TERMINAL_PROMPT=0", "GOENV=off", "CGO_ENABLED=0",
                f"GOTOOLCHAIN={GO}", "GOPROXY=https://proxy.golang.org", "GOSUMDB=sum.golang.org",
                "GOMAXPROCS=2", "GOMEMLIMIT=512MiB", "/bin/sh", "-ec", BUILD_SH, "build", SHA,
                "1.14.8-yohaku." + SHA[:12], stdout=artifact)
        with new.open("rb") as artifact:
            if artifact.read(4) != b"\x7fELF":
                fail("构建没有生成 Linux 可执行文件。")
            artifact.seek(0)
            checksum = hashlib.file_digest(artifact, "sha256").hexdigest()
        new.chmod(0o755)
        os.replace(new, BIN)
        atomic(digest, checksum + "\n")
    finally:
        new.unlink(missing_ok=True)


def choose_listen():
    try:
        with socket.socket(socket.AF_INET6) as sock:
            sock.bind(("::", 0))
        return "::"
    except OSError:
        return "0.0.0.0"


def require_free(port, udp=False):
    args = ["ss", "-H", "-lun" if udp else "-ltn", "sport", "=", f":{port}"]
    if output(*args):
        fail(f"{'UDP' if udp else 'TCP'} {port} 已占用，请先处理端口冲突。")


def certify(s, email):
    if not (CERT / "fullchain.pem").is_file() or not (CERT / "privkey.pem").is_file():
        require_free(80)
        run("certbot", "certonly", "--standalone", "--preferred-challenges", "http", "--non-interactive",
            "--agree-tos", "--email", email, "--cert-name", NAME, "-d", s["domain"], umask=0o022)
    # Avoid using an existing lineage with the wrong name or a stale certificate.
    run("openssl", "x509", "-checkend", "0", "-noout", "-in", CERT / "fullchain.pem",
        stdout=subprocess.DEVNULL)
    run("openssl", "verify", "-purpose", "sslserver", "-verify_hostname", s["domain"], "-untrusted",
        CERT / "chain.pem", CERT / "cert.pem", stdout=subprocess.DEVNULL)


def select_revision(revision):
    link = ROOT / ".next"
    link.unlink(missing_ok=True)
    link.symlink_to(revision.name, target_is_directory=True)
    os.replace(link, CURRENT)


def verify_running(s):
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(["h2"])
    hosts = ["127.0.0.1"]
    if s["listen"] == "::":
        hosts.append("::1")
    error = None
    for _ in range(15):
        try:
            for host in hosts:
                with socket.create_connection((host, 443), timeout=2) as sock:
                    with ctx.wrap_socket(sock, server_hostname=s["domain"]) as tls:
                        if tls.selected_alpn_protocol() != "h2":
                            fail("ALPN 未协商为 h2。")
            pid = int(output("systemctl", "show", "-p", "MainPID", "--value", UNIT))
            if pid > 0 and f"pid={pid}," in output("ss", "-H", "-lunp", "sport", "=", ":443"):
                return
            error = "UDP 监听进程尚未就绪"
        except OSError as e:
            error = str(e)
        time.sleep(0.4)
    fail(f"本机 TLS/UDP 监听验证失败：{error}")


def apply(s, uid):
    old = CURRENT.resolve(strict=True) if CURRENT.is_symlink() else None
    revision = Path(tempfile.mkdtemp(prefix="revision-", dir=ROOT))
    switched = False
    try:
        write_json(revision / "state.json", s)
        atomic(revision / "egress.nft", nft_rules(s, uid))
        run("nft", "-c", "-f", revision / "egress.nft")
        if s["devices"]:
            cert = revision / "check-cert"
            cert.mkdir()
            (cert / "chain.pem").symlink_to(CERT / "fullchain.pem")
            (cert / "key.pem").symlink_to(CERT / "privkey.pem")
            write_json(revision / "check.json", server_config(s, cert))
            run(BIN, "check", "-c", revision / "check.json")
            (revision / "check.json").unlink()
            shutil.rmtree(cert)
            write_json(revision / "server.json", server_config(s))
            clients = revision / "clients"
            clients.mkdir(mode=0o700)
            for n in s["devices"]:
                write_json(clients / (n + ".json"), client_config(s, n))
        select_revision(revision)
        switched = True
        edit_include(True)
        if s["devices"]:
            run("systemctl", "restart", UNIT)
            verify_running(s)
            run("systemctl", "enable", UNIT)
        else:
            run("systemctl", "disable", "--now", UNIT)
    except BaseException:
        if switched:
            if old:
                select_revision(old)
                prior = json.loads((old / "state.json").read_text())
                if prior["devices"]:
                    run("systemctl", "restart", UNIT)
                    run("systemctl", "enable", UNIT)
                else:
                    run("systemctl", "disable", "--now", UNIT)
            else:
                run("systemctl", "disable", "--now", UNIT)
                edit_include(False)
                CURRENT.unlink()
                run("nft", "destroy", "table", "inet", TABLE)
        shutil.rmtree(revision)
        raise
    # Older revisions contain superseded device secrets. Keep only the committed state.
    for path in ROOT.glob("revision-*"):
        if path != revision and path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)


def load_state():
    if not OWNER.is_file() or not (CURRENT / "state.json").is_file():
        fail("尚未完成安装。")
    return json.loads((CURRENT / "state.json").read_text())


def install(a):
    old = load_state() if CURRENT.is_symlink() else None
    domain = domain_name(a.domain or (old and old["domain"]) or input("指向这台 VPS 的域名："))
    if old and old["domain"] != domain:
        fail("现有安装使用其他域名。")
    email = a.email
    if not all((CERT / name).is_file() for name in ("fullchain.pem", "privkey.pem")):
        email = email or input("Let's Encrypt 证书邮箱：").strip()
        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
            fail("证书邮箱格式有误。")
    ips = endpoints(domain)
    listen = choose_listen()
    if listen == "0.0.0.0" and any(":" in ip for ip in ips):
        fail("域名含 AAAA，但主机未启用 IPv6。")
    if old:
        s = old.copy()
    else:
        n = device_name(a.device or "device1")
        s = {"domain": domain, "identity": psk(), "devices": {n: new_device()}}
    if old and a.device and a.device not in s["devices"]:
        fail("已有安装请用 add-device 添加设备。")
    s.update(addresses=ips, listen=listen,
             dns_ip="1.1.1.1" if "." in ips[0] else "2606:4700:4700::1111",
             tcp_ports=a.tcp_ports or s.get("tcp_ports", "80,443"),
             udp_ports=a.udp_ports or s.get("udp_ports", "443"))
    ports(s["tcp_ports"])
    ports(s["udp_ports"])
    packages = ["ca-certificates", "git", "golang-go", "certbot", "nftables", "iproute2", "openssl"]
    if any(subprocess.run(["dpkg-query", "-W", "-f=${db:Status-Status}", p],
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True).stdout != "installed"
           for p in packages):
        run("apt-get", "update", umask=0o022)
        run("apt-get", "install", "-y", "--no-install-recommends", *packages, umask=0o022)
    if NFTCONF.is_symlink() or not NFTCONF.is_file():
        fail("需要标准 Debian nftables.conf 文件。")
    if not old or not old["devices"]:
        require_free(443)
        require_free(443, udp=True)
    account = ensure_owner()
    certify(s, email)
    print("正在校验核心。首次从锁定提交编译，耗时取决于 VPS。", flush=True)
    build()
    atomic(UNIT_FILE, SYSTEMD, 0o644)
    HOOK.parent.mkdir(parents=True, exist_ok=True)
    atomic(HOOK, RENEW, 0o755)
    run("systemctl", "daemon-reload")
    run("systemctl", "enable", "--now", "certbot.timer")
    apply(s, account.pw_uid)
    if s["devices"]:
        print("已完成。设备客户端配置目录：", CURRENT / "clients")
    else:
        print("没有已授权设备，服务已停止。使用 add-device 新增设备。")


def uninstall():
    if not OWNER.is_file() or OWNER.read_text() != "installer-v1\n":
        fail("没有找到本脚本的安装标记。")
    if UNIT_FILE.is_file():
        run("systemctl", "disable", "--now", UNIT)
    edit_include(False)
    run("nft", "destroy", "table", "inet", TABLE)
    HOOK.unlink(missing_ok=True)
    if (LE / "renewal" / (NAME + ".conf")).is_file():
        run("certbot", "delete", "--non-interactive", "--cert-name", NAME)
    UNIT_FILE.unlink(missing_ok=True)
    run("systemctl", "daemon-reload")
    if APP.is_dir():
        shutil.rmtree(APP)
    try:
        pwd.getpwnam(NAME)
    except KeyError:
        pass
    else:
        run("userdel", NAME)
    shutil.rmtree(ROOT)
    print("已卸载代理。")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    cmd = parser.add_subparsers(dest="op", required=True)
    setup = cmd.add_parser("install", help="安装或重新应用配置")
    for flag in ["domain", "email", "device", "tcp-ports", "udp-ports"]:
        setup.add_argument("--" + flag)
    for op in ["add-device", "remove-device"]:
        cmd.add_parser(op).add_argument("name")
    cmd.add_parser("status")
    cmd.add_parser("uninstall").add_argument("--yes", action="store_true", required=True)
    a = parser.parse_args()
    if os.geteuid() != 0:
        fail("请用 root 或 sudo 执行。")
    if os.freedesktop_os_release().get("VERSION_ID") != "13" or os.freedesktop_os_release().get("ID") != "debian":
        fail("本脚本适用于 Debian 13。")
    if not Path("/run/systemd/system").is_dir():
        fail("需要正在运行的 systemd。")
    os.umask(0o077)
    with open("/run/yohaku-proxy-install.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if a.op == "install":
            install(a)
        elif a.op == "uninstall":
            uninstall()
        else:
            s = load_state()
            if a.op == "status":
                print(f"{s['domain']}  sing-box {SHA[:12]}  TCP/443 + UDP/443")
                print("目标端口 TCP", s["tcp_ports"], "UDP", s["udp_ports"])
                print("设备：", ", ".join(s["devices"]) or "无")
                print("服务：", output("systemctl", "show", "-p", "ActiveState", "--value", UNIT))
                return
            n = device_name(a.name)
            if a.op == "add-device":
                if n in s["devices"]:
                    fail("设备已存在。")
                s["devices"][n] = new_device()
            else:
                if n not in s["devices"]:
                    fail("设备不存在。")
                del s["devices"][n]
            apply(s, pwd.getpwnam(NAME).pw_uid)
            print(CURRENT / "clients" / (n + ".json") if a.op == "add-device" else "已撤销设备。")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError, EOFError) as exc:
        sys.exit(f"部署未完成：{exc}")
