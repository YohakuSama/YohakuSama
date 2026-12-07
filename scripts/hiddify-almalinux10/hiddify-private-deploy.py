#!/usr/bin/env python3
"""Private authenticated Hiddify server, pinned release, gated deployment.
Target: fresh AlmaLinux 10.x Minimal, SELinux Enforcing, systemd, public IPv4; optional native IPv6.
Run: sudo python3 hiddify-private-deploy.py deploy --domain vpn.example.com --email admin@example.com
The server is not exposed until all local runtime acceptance tests pass.
"""
from __future__ import annotations

import argparse
import copy
import contextlib
import fcntl
import hashlib
import http.server
import ipaddress
import json
import os
import pathlib
import pwd
import re
import secrets
import shutil
import signal
import socket
import statistics
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import uuid
from urllib.parse import urlparse

P = pathlib.Path
VERSION = "v6.0.0"
ASSETS = {
    "x86_64": ("amd64", "52cd400649a454bb90e8c37a6043df57d758842d1645b93b7ad23cff338ac7c4"),
    "aarch64": ("arm64", "bd698b5869a85163cb5083135e7683c281a8d680a4685d69c7f82e96086ae30e"),
}
USER = "hiddify-private"
SERVICE = "hiddify-private.service"
TIMER = "hiddify-private-guard.timer"
RENEW_TIMER = "hiddify-private-renew.timer"
UPDATE_TIMER = "hiddify-private-security-update.timer"
OWNED_UNITS = (SERVICE, TIMER, "hiddify-private-guard.service", RENEW_TIMER,
               "hiddify-private-renew.service", UPDATE_TIMER,
               "hiddify-private-security-update.service")
INSTALLER_VERSION = "2.0.3-almalinux10"
TABLE = "hiddify_private"
ETC = P("/etc/hiddify-private")
OPT = P("/opt/hiddify-private")
RUNTIME = P("/var/lib/hiddify-private-runtime")
STATE = P("/var/lib/hiddify-private-deploy")
BIN = OPT / "hiddify-core"
TOOL = P("/usr/local/sbin/hiddify-private-deploy")
UNIT = P("/etc/systemd/system")
HOOK = P("/etc/letsencrypt/renewal-hooks/deploy/hiddify-private")
SYSCTL = P("/etc/sysctl.d/91-hiddify-private.conf")
MODULES = P("/etc/modules-load.d/hiddify-private.conf")
PROFILE = P("/root/hiddify-private-client.json")
CERT_NAME = "hiddify-private"
LINEAGE = P("/etc/letsencrypt/live") / CERT_NAME
REPORT = STATE / "acceptance.json"
TEST_URL = "https://example.com/"
DMIT = "https://abuse-team-cloudflare-reverse-proxy.dmit.com/"
AWG_PORT = 51820
PORT = 443
# Deliberately exclude local, non-routable, transition and metadata destinations.
# Block Azure host virtual IP as well. Destination ACL is enforced by both core and nftables.
DENY4 = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
         "168.63.129.16/32", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
         "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
         "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4"]
DENY6 = ["::/96", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48",
         "100::/64", "2001::/32", "2001:db8::/32", "2002::/16", "fc00::/7",
         "fe80::/10", "fec0::/10", "ff00::/8"]
RESULTS = []


def info(s):
    print(f"[hiddify-private] {s}", flush=True)


def die(s):
    raise RuntimeError(s)


def run(args, *, check=True, capture=True, input=None, timeout=120, env=None, cwd=None):
    args = [str(a) for a in args]
    p = subprocess.run(args, text=True, input=input, capture_output=capture,
                       timeout=timeout, env=env, cwd=cwd)
    if check and p.returncode:
        # Do not print stdout: some commands manipulate secrets or configuration files.
        tail = (p.stderr or "").strip()[-1000:] if capture and P(args[0]).name not in {"hiddify-core", "wg"} else ""
        raise RuntimeError(f"Command failed ({p.returncode}): {args[0]} {args[1] if len(args)>1 else ''}; {tail}")
    return p


def root_required():
    if os.geteuid() != 0:
        die("Run this command as root (sudo).")


def require(condition, message):
    if not condition:
        die(message)


def atomic_write(path, data, mode=0o600, uid=0, gid=0):
    path = P(path)
    fd, name = tempfile.mkstemp(prefix=".new-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data.encode() if isinstance(data, str) else data)
            f.flush()
            os.fsync(f.fileno())
            os.fchmod(f.fileno(), mode)
            os.fchown(f.fileno(), uid, gid)
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def write_json(path, data, **kwargs):
    atomic_write(path, json.dumps(data, indent=2, ensure_ascii=False) + "\n", **kwargs)


def read_json(path):
    return json.loads(P(path).read_text())


def check_pass(name):
    RESULTS.append({"name": name, "result": "PASS"})
    info("PASS: " + name)


def core_env():
    return {**os.environ, "LD_LIBRARY_PATH": str(OPT)}


def wgkey():
    return run(["wg", "genkey"]).stdout.strip()


def wgpub(private):
    return run(["wg", "pubkey"], input=private + "\n").stdout.strip()


def wgpsk():
    return run(["wg", "genpsk"]).stdout.strip()


def validate_domain(domain):
    domain = domain.strip().lower().rstrip(".")
    require(len(domain) <= 253 and "." in domain, "Use a real FQDN, not an IP address.")
    require(all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x) for x in domain.split(".")),
            "Invalid domain. Use ASCII/punycode DNS name.")
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        return domain
    die("Use an owned DNS name, not an IP address.")


def validate_email(email):
    require(re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email) and not email.startswith("-"),
            "Invalid ACME contact email.")
    return email


def mkdir_exact(path, mode, gid=None):
    # The process umask is deliberately 077; set final directory permissions explicitly.
    path.mkdir(mode=0o700)
    if gid is not None:
        os.chown(path, 0, gid)
    path.chmod(mode)


def fresh_paths():
    return [ETC, OPT, STATE, RUNTIME, TOOL, HOOK, SYSCTL, MODULES, PROFILE,
            *(UNIT / unit for unit in OWNED_UNITS)]


def system_preflight(reuse_certificate=False):
    root_required()
    release = {}
    for line in P("/etc/os-release").read_text().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            release[k] = v.strip('"')
    require(release.get("ID") == "almalinux" and release.get("VERSION_ID", "").split(".")[0] == "10",
            "This installer targets AlmaLinux 10.x only (not Kitten, RHEL, or Ubuntu).")
    require(sys.version_info >= (3, 12), "Python 3.12+ is required for safe archive extraction.")
    require(shutil.which("getenforce") and run(["getenforce"]).stdout.strip() == "Enforcing",
            "SELinux must already be Enforcing; the installer will not change its mode.")
    require(shutil.which("ss"), "The standard AlmaLinux iproute package is required before preflight.")
    require(P("/run/systemd/system").is_dir(), "A real systemd VPS is required.")
    require(os.uname().machine in ASSETS, "Only amd64 and arm64 are supported.")
    for p in fresh_paths():
        require(not p.exists() and not p.is_symlink(), f"Existing deployment or path: {p}; refusing overwrite.")
    renewal = P("/etc/letsencrypt/renewal") / (CERT_NAME + ".conf")
    if reuse_certificate:
        require(renewal.is_file() and LINEAGE.is_dir(), "No complete existing ACME lineage to reuse.")
    else:
        require(not renewal.exists() and not LINEAGE.exists(),
                "Existing certificate lineage: use --reuse-certificate for a verified matching certificate.")
    try:
        pwd.getpwnam(USER)
    except KeyError:
        pass
    else:
        die("Dedicated user already exists; refusing to reuse it.")
    # Never run two independent firewall *services*, or let nftables.service flush our table.
    require(run(["systemctl", "is-active", "nftables.service"], check=False).returncode != 0
            and run(["systemctl", "is-enabled", "nftables.service"], check=False).stdout.strip()
            not in {"enabled", "enabled-runtime", "linked", "linked-runtime"},
            "Existing nftables.service must be integrated by the administrator; no firewall will be disabled.")
    if not firewalld_active():
        require(run(["systemctl", "is-enabled", "firewalld.service"], check=False).stdout.strip()
                not in {"enabled", "enabled-runtime"},
                "firewalld is enabled but stopped. Start it normally, verify SSH, then retry.")
    require(not run(["ss", "-H", "-ltn", "sport = :80"], check=False).stdout.strip(), "TCP 80 is already in use.")
    require(not run(["ss", "-H", "-ltn", "sport = :443"], check=False).stdout.strip(), "TCP 443 is already in use.")
    for p in (PORT, AWG_PORT):
        require(not run(["ss", "-H", "-lun", f"sport = :{p}"], check=False).stdout.strip(), f"UDP {p} is already in use.")


def firewalld_active():
    return run(["systemctl", "is-active", "--quiet", "firewalld.service"], check=False).returncode == 0


def install_dependencies():
    info("Installing AlmaLinux 10 packages via DNF and Fedora EPEL; no distribution upgrade or kernel replacement.")
    env = {**os.environ, "LC_ALL": "C"}
    def dnf(*args):
        run(["dnf", "-y", *args], capture=False, timeout=1800, env=env)
    dnf("install", "epel-release", "dnf-plugins-core")
    dnf("config-manager", "--set-enabled", "crb")
    # Minimal images often ship curl-minimal. Do not use --allowerasing or blindly swap RPMs.
    dnf("install", "ca-certificates", "certbot", "nftables", "wireguard-tools", "iproute",
        "bind-utils", "openssl", "policycoreutils", "kmod", "procps-ng", "util-linux", "shadow-utils")
    if not shutil.which("curl"):
        dnf("install", "curl")
    def http2_curl():
        return ("HTTP2" in run(["curl", "-V"]).stdout and
                "--proxy-http2" in run(["curl", "--help", "all"]).stdout)
    if not http2_curl() and run(["rpm", "-q", "curl-minimal"], check=False).returncode == 0:
        info("Replacing curl-minimal with the official full curl package for mandatory HTTP/2 tests.")
        dnf("swap", "curl-minimal", "curl")
    require(http2_curl(), "Installed curl does not support mandatory HTTP/2 proxy tests.")
    require(run(["nft", "list", "table", "inet", TABLE], check=False).returncode != 0,
            f"Firewall table {TABLE} already exists; refusing to change it.")
    require(run(["getenforce"]).stdout.strip() == "Enforcing", "SELinux is no longer Enforcing.")
    check_pass("AlmaLinux packages, HTTP/2 curl and SELinux Enforcing")


def assigned_global_addresses(links):
    # iproute2 can emit empty addr_info objects when filtering by scope.
    # Only the local field denotes a locally assigned address; never use peer/address.
    for link in links:
        for record in link.get("addr_info", []):
            raw = record.get("local")
            if not isinstance(raw, str) or not raw:
                continue
            try:
                address = ipaddress.ip_address(raw)
            except ValueError:
                continue
            if address.is_global:
                yield link["ifname"], address


def firewall_zones(ip, ipv6):
    # Resolve only interfaces owning the public DNS addresses; never change the default zone or SSH.
    if not firewalld_active():
        require(not run(["nft", "list", "ruleset"]).stdout.strip(),
                "Existing nftables rules without active firewalld require manual integration.")
        return []
    require(shutil.which("firewall-cmd"), "Running firewalld has no firewall-cmd.")
    require(run(["firewall-cmd", "--state"]).stdout.strip() == "running", "firewalld is unavailable.")
    active = run(["firewall-cmd", "--get-active-zones"]).stdout
    require(not re.search(r"^\s+sources:\s*\S", active, re.M),
            "Source-bound firewalld zones require manual integration; refusing to guess firewall policy.")
    wanted = {ipaddress.ip_address(x) for x in (ip, ipv6) if x}
    zones = set()
    links = json.loads(run(["ip", "-j", "addr", "show", "scope", "global"]).stdout)
    addresses = list(assigned_global_addresses(links))
    require(wanted <= {address for _, address in addresses},
            "Cannot locate all public DNS addresses on local interfaces.")
    for interface in sorted({name for name, address in addresses if address in wanted}):
        r = run(["firewall-cmd", "--get-zone-of-interface=" + interface], check=False)
        zone = r.stdout.strip()
        if r.returncode or not zone or zone == "no zone":
            zone = run(["firewall-cmd", "--get-default-zone"]).stdout.strip()
        require(re.fullmatch(r"[A-Za-z0-9_-]+", zone), "Invalid firewalld zone.")
        zones.add(zone)
    require(zones, "Cannot determine the firewalld zone of the VPS public interface.")
    return sorted(zones)


def fw_args(zone, permanent=False):
    return ["firewall-cmd"] + (["--permanent"] if permanent else []) + ["--zone=" + zone]


def add_host_ports(ports):
    # Snapshot each runtime/permanent rule *before* adding it. Rollback removes only our additions.
    zones = read_json(STATE / "deployment.json")["firewalld_zones"]
    if not zones:
        return
    require(firewalld_active(), "firewalld stopped during deployment.")
    record = STATE / "firewalld-owned.json"
    changes = read_json(record) if record.exists() else []
    for zone in zones:
        for port in ports:
            for permanent in (False, True):
                cmd = fw_args(zone, permanent)
                r = run(cmd + ["--query-port=" + port], check=False)
                require(r.returncode in (0, 1), f"Cannot query firewalld {zone}/{port}.")
                if r.returncode == 0:
                    continue
                entry = {"zone": zone, "port": port, "permanent": permanent}
                if entry not in changes:
                    changes.append(entry)
                    write_json(record, changes)
                run(cmd + ["--add-port=" + port])
                require(run(cmd + ["--query-port=" + port], check=False).returncode == 0,
                        f"Failed to verify firewalld {zone}/{port}.")


def restore_host_ports():
    record = STATE / "firewalld-owned.json"
    if not record.exists():
        return
    if not firewalld_active():
        die("firewalld is stopped; cannot restore recorded rules. Start firewalld then retry uninstall.")
    remaining = read_json(record)
    while remaining:
        entry = remaining[-1]
        cmd = fw_args(entry["zone"], entry["permanent"])
        r = run(cmd + ["--query-port=" + entry["port"]], check=False)
        require(r.returncode in (0, 1), "Cannot query installer-owned firewalld port during rollback.")
        if r.returncode == 0:
            run(cmd + ["--remove-port=" + entry["port"]])
        require(run(cmd + ["--query-port=" + entry["port"]], check=False).returncode == 1,
                "Failed to restore installer-owned firewalld port.")
        remaining.pop()
        write_json(record, remaining)
    record.unlink()


def check_host_ports():
    meta = read_json(STATE / "deployment.json")
    zones = meta["firewalld_zones"]
    if not zones:
        require(not firewalld_active(), "firewalld was started after installation; revalidate firewall integration.")
        return
    require(firewalld_active(), "Expected host firewalld is not running.")
    require(firewall_zones(meta["ipv4"], meta.get("ipv6")) == zones,
            "Public interface firewalld zone changed; revalidation required.")
    for zone in zones:
        for port in ("80/tcp", "443/tcp", "443/udp", f"{AWG_PORT}/udp"):
            for permanent in (False, True):
                require(run(fw_args(zone, permanent) + ["--query-port=" + port], check=False).returncode == 0,
                        f"Required firewalld permission missing: {zone}/{port}.")


def selinux_restore(*paths):
    require(run(["getenforce"]).stdout.strip() == "Enforcing", "SELinux is not Enforcing.")
    for path in paths:
        if P(path).exists():
            run(["restorecon", "-R", str(path)])


def dns_preflight(domain):
    info("Checking public DNS against this VPS's assigned addresses (no CDN/reverse proxy).")
    links = json.loads(run(["ip", "-j", "addr", "show", "scope", "global"]).stdout)
    local = {address for _, address in assigned_global_addresses(links)}
    require(local, "No assigned public address found; inspect ip -j addr show scope global.")
    public = {}
    for q, v in (("A", 4), ("AAAA", 6)):
        output = run(["dig", "@9.9.9.9", "+time=5", "+tries=2", "+short", domain, q]).stdout
        found = set()
        for line in output.splitlines():
            try:
                a = ipaddress.ip_address(line.strip())
            except ValueError:
                continue
            if a.version == v:
                found.add(a)
        public[v] = found
        require(found <= local, f"{q} record does not point directly to an address assigned to this VPS.")
    require(len(public[4]) == 1, "Exactly one public IPv4 A record is required. NAT and CDN deployments are not supported.")
    require(len(public[6]) <= 1, "At most one native AAAA record is supported.")
    ip = str(next(iter(public[4])))
    ipv6 = str(next(iter(public[6]))) if public[6] else None
    check_pass("Public DNS and VPS address ownership")
    return ip, ipv6


def release_payload(dest):
    # v6.0.0 CLI packaging: glibc/musl build the core directly; purego may ship Cronet separately.
    bins = [p for p in dest.rglob("hiddify-core") if p.is_file() and not p.is_symlink()]
    require(len(bins) == 1, "Unexpected archive layout; cannot locate a unique hiddify-core binary.")
    libs = list(dest.rglob("libcronet.so"))
    require(len(libs) <= 1 and all(p.is_file() and not p.is_symlink() for p in libs),
            "Unexpected or ambiguous Cronet library in the release archive.")
    return bins[0], libs[0] if libs else None


def check_core_runtime(binary, env):
    # Run the loader check only after the upstream archive digest has been verified.
    # A standalone CLI does not need a separately packaged Cronet shared library.
    require(shutil.which("ldd"), "ldd is required to verify the core's ELF dependencies.")
    result = run(["ldd", binary], check=False, env={**env, "LC_ALL": "C"}, timeout=30)
    details = (result.stdout + "\n" + result.stderr).strip()
    require("not found" not in details.lower(), "Unresolved core ELF dependency: " + details[-1500:])
    require(result.returncode == 0 or details in {"not a dynamic executable", "statically linked"},
            "Core ELF dependency check failed: " + details[-1500:])
    result = run([binary, "version"], check=False, env=env, timeout=30)
    require(result.returncode == 0, "Core version command failed: " + result.stderr.strip()[-1000:])
    require(re.search(r"(?<![\d.])v?6\.0\.0(?![\d.])", result.stdout) is not None,
            "Downloaded core does not report expected version 6.0.0.")
    return result.stdout


def download_core():
    arch, sha = ASSETS[os.uname().machine]
    asset = f"hiddify-core-linux-{arch}-glibc.tar.gz"
    url = f"https://github.com/hiddify/hiddify-core/releases/download/{VERSION}/{asset}"
    info(f"Downloading pinned {VERSION} ({arch}) and verifying published SHA-256.")
    with tempfile.TemporaryDirectory(prefix="hiddify-download-") as d:
        d = P(d)
        archive = d / asset
        run(["curl", "--proto", "=https", "--tlsv1.2", "-fL", "--retry", "3", "--connect-timeout", "20",
             "--max-time", "300", "-o", archive, url], timeout=330)
        require(hashlib.file_digest(archive.open("rb"), "sha256").hexdigest() == sha,
                "Upstream archive SHA-256 mismatch. Do not bypass this check.")
        dest = d / "extracted"
        dest.mkdir()
        with tarfile.open(archive, "r:gz") as tar:
            # Python 3.12+ safe extraction filter rejects escaping paths and unsafe links.
            tar.extractall(dest, filter="data")
        binary, cronet = release_payload(dest)
        mkdir_exact(OPT, 0o755)
        shutil.copy2(binary, BIN)
        os.chmod(BIN, 0o755)
        if cronet is not None:
            shutil.copy2(cronet, OPT / "libcronet.so")
            os.chmod(OPT / "libcronet.so", 0o644)
        info("Release payload: hiddify-core" + (" + libcronet.so" if cronet else " (standalone CLI)"))
    ver = check_core_runtime(BIN, core_env())
    check_pass("Core ELF dependencies and executable version")
    atomic_write(STATE / "core-version.txt", ver)
    write_json(STATE / "release.json", {"version": VERSION, "asset": asset, "archive_sha256": sha,
              "binary_sha256": hashlib.file_digest(BIN.open("rb"), "sha256").hexdigest(),
              "library_sha256": hashlib.file_digest((OPT / "libcronet.so").open("rb"), "sha256").hexdigest()
              if (OPT / "libcronet.so").is_file() else None})
    check_pass("Pinned Hiddify Core release and SHA-256")


def awg_options():
    # Native AWG 3.x header protection, conservative MTU; keep handshake flood protection enabled.
    # No third-party decoy, protocol imitation, or external fallback is configured.
    values = set()
    while len(values) < 4:
        values.add(secrets.randbelow(2**31 - 5) + 5)
    options = {f"h{i}": str(v) for i, v in enumerate(sorted(values), 1)}
    options.update({"s1": 16, "s2": 16, "s3": 16, "s4": 16,
                    "header_protection_key": secrets.token_hex(32), "disable_cookies": False})
    return options


def build_configs(domain, public_ip, ipv6, keys, options):
    # Shared certificate, distinct credentials per protocol. No REALITY, reverse proxy or fallback.
    server_tls = {"enabled": True, "server_name": domain, "min_version": "1.3",
                  "certificate_path": str(ETC / "fullchain.pem"), "key_path": str(ETC / "privkey.pem")}
    def stls(alpn):
        return {**server_tls, "alpn": [alpn]}
    def ctls(alpn):
        return {"enabled": True, "server_name": domain, "min_version": "1.3", "alpn": [alpn], "insecure": False}
    # IPv4-only listeners when there is no advertised native IPv6, dual-stack otherwise.
    listen = "::" if ipv6 else "0.0.0.0"
    xhttp = {"type": "xhttp", "host": domain, "path": keys["path"], "mode": "auto"}
    server_awg = {"type": "awg", "tag": "awg-in", "useIntegratedTun": False,
                  "private_key": keys["server_private"], "address": ["10.89.73.1/24", "fd89:73::1/64"],
                  "mtu": 1280, "listen_port": AWG_PORT, "mtu_discovery": False,
                  "awg": copy.deepcopy(options),
                  "peers": [{"name": "owner", "public_key": keys["client_public"],
                             "preshared_key": keys["psk"],
                             "allowed_ips": ["10.89.73.2/32", "fd89:73::2/128"]}]}
    dns = {"servers": [{"type": "udp", "tag": "resolver", "server": "9.9.9.9", "server_port": 53}],
           "final": "resolver"}
    rules = [{"ip_cidr": DENY4 + DENY6, "action": "reject"},
             {"ip_is_private": True, "action": "reject"},
             {"domain_suffix": ["localhost", "local", "internal", "home.arpa"], "action": "reject"},
             {"port": [25], "action": "reject"}]
    server = {"log": {"level": "warn", "timestamp": True},
              "dns": dns, "inbounds": [
                  {"type": "vless", "tag": "xhttp-in", "listen": listen, "listen_port": PORT,
                   "users": [{"name": "owner", "uuid": keys["uuid"]}], "tls": stls("h2"), "transport": xhttp},
                  {"type": "hysteria2", "tag": "hy2-in", "listen": listen, "listen_port": PORT,
                   "users": [{"name": "owner", "password": keys["hy2"]}],
                   "ignore_client_bandwidth": True, "tls": stls("h3")}
              ], "endpoints": [server_awg], "outbounds": [{"type": "direct", "tag": "internet"}],
              "route": {"rules": rules, "default_domain_resolver": "resolver", "final": "internet"}}
    # HY2 absent masquerade => built-in 404. No unauthenticated remote proxy.
    # XHTTP packet-up is selected explicitly on the client; server accepts the matching mode.
    client = {"outbounds": [
        {"type": "vless", "tag": "TCP-XHTTP", "server": domain, "server_port": PORT,
         "uuid": keys["uuid"], "tls": ctls("h2"),
         "transport": {**xhttp, "mode": "packet-up"}},
        {"type": "hysteria2", "tag": "QUIC-Hysteria2", "server": domain, "server_port": PORT,
         "password": keys["hy2"], "tls": ctls("h3")}
    ], "endpoints": [{"type": "awg", "tag": "UDP-AmneziaWG", "useIntegratedTun": False,
                       "private_key": keys["client_private"], "address": ["10.89.73.2/32", "fd89:73::2/128"],
                       "mtu": 1280, "mtu_discovery": False, "awg": copy.deepcopy(options),
                       "peers": [{"address": public_ip, "port": AWG_PORT, "public_key": keys["server_public"],
                                  "preshared_key": keys["psk"], "allowed_ips": ["0.0.0.0/0", "::/0"],
                                  "persistent_keepalive_interval": 25}]}]}
    return server, client


def firewall_text(uid, closed=True, ipv6=False):
    # Only this service UID's new outbound connections are constrained; SSH and unrelated services
    # are untouched. Reply direction permits return traffic to authorized remote clients.
    gate = ('iifname != "lo" tcp dport 443 drop\n'
            '        iifname != "lo" udp dport { 443, 51820 } drop') if closed else ""
    # AWG uses a wildcard UDP listener. Disable unadvertised IPv6 on all three service ports.
    v6gate = '' if ipv6 else ('meta nfproto ipv6 iifname != "lo" tcp dport 443 drop\n'
                              '        meta nfproto ipv6 iifname != "lo" udp dport { 443, 51820 } drop')
    return f'''table inet {TABLE} {{
    set blocked4 {{ type ipv4_addr; flags interval; elements = {{ {', '.join(DENY4)} }} }}
    set blocked6 {{ type ipv6_addr; flags interval; elements = {{ {', '.join(DENY6)} }} }}
    counter outbound_original {{ }}
    counter denied {{ }}
    chain input {{
        type filter hook input priority -5; policy accept;
        {gate}
        {v6gate}
    }}
    chain output {{
        type filter hook output priority -5; policy accept;
        meta skuid {uid} ct direction reply ct state {{ established, related }} accept
        meta skuid {uid} ip daddr @blocked4 counter name denied reject
        meta skuid {uid} ip6 daddr @blocked6 counter name denied reject
        meta skuid {uid} fib daddr type local counter name denied reject
        meta skuid {uid} tcp dport 25 counter name denied reject
        meta skuid {uid} counter name outbound_original
    }}
}}
'''


def apply_firewall():
    text = (ETC / "firewall.nft").read_text()
    exists = run(["nft", "list", "table", "inet", TABLE], check=False).returncode == 0
    transaction = (f"delete table inet {TABLE}\n" if exists else "") + text
    run(["nft", "-c", "-f", "-"], input=transaction)
    run(["nft", "-f", "-"], input=transaction)


def firewall_fingerprint():
    data = json.loads(run(["nft", "-j", "list", "table", "inet", TABLE]).stdout)
    # Remove runtime handles and packet/byte counts; keep rules and their order.
    def clean(x):
        if isinstance(x, dict):
            return {k: clean(v) for k, v in x.items() if k not in {"handle", "packets", "bytes", "metainfo"}}
        if isinstance(x, list):
            return [clean(v) for v in x if not (isinstance(v, dict) and "metainfo" in v)]
        return x
    return hashlib.sha256(json.dumps(clean(data), sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def counter(name):
    data = json.loads(run(["nft", "-j", "list", "counter", "inet", TABLE, name]).stdout)
    for entry in data.get("nftables", []):
        if "counter" in entry:
            return int(entry["counter"]["packets"])
    die(f"Missing firewall counter {name}")


def set_gate(closed):
    meta = read_json(STATE / "deployment.json")
    uid = pwd.getpwnam(USER).pw_uid
    atomic_write(ETC / "firewall.nft", firewall_text(uid, closed, bool(meta.get("ipv6"))))
    apply_firewall()
    atomic_write(STATE / "firewall.sha256", firewall_fingerprint() + "\n")
    atomic_write(STATE / "firewall-file.sha256", hashlib.file_digest((ETC / "firewall.nft").open("rb"), "sha256").hexdigest() + "\n")


def verify_files():
    manifest = read_json(STATE / "release.json")
    files = [
        (BIN, manifest["binary_sha256"], "Core binary"),
        (ETC / "config.json", (STATE / "config.sha256").read_text().strip(), "Server config"),
        (ETC / "firewall.nft", (STATE / "firewall-file.sha256").read_text().strip(), "Firewall source file"),
    ]
    library = OPT / "libcronet.so"
    allowed = {BIN.name}
    if manifest["library_sha256"] is not None:
        files.append((library, manifest["library_sha256"], "Core library"))
        allowed.add(library.name)
    require({p.name for p in OPT.iterdir()} == allowed, "Unexpected or missing file in pinned core directory.")
    for p, expected, label in files:
        require(p.is_file() and not p.is_symlink(), label + " is missing or not a regular file.")
        with p.open("rb") as f:
            require(hashlib.file_digest(f, "sha256").hexdigest() == expected, label + " changed without revalidation.")


def start_firewall():
    # Check approved file hashes before the daemon starts, including after a reboot.
    verify_files()
    check_host_ports()
    require(run(["getenforce"]).stdout.strip() == "Enforcing", "SELinux is not Enforcing.")
    apply_firewall()
    require(firewall_fingerprint() == (STATE / "firewall.sha256").read_text().strip(),
            "Applied firewall differs from approved rules.")


def guard():
    root_required()
    if run(["systemctl", "is-active", "--quiet", SERVICE], check=False).returncode:
        return
    try:
        require(run(["getenforce"]).stdout.strip() == "Enforcing", "SELinux is not Enforcing.")
        check_host_ports()
        expected = (STATE / "firewall.sha256").read_text().strip()
        require(firewall_fingerprint() == expected, "Firewall guard differs from approved rules.")
        verify_files()
    except Exception as e:
        info(f"GUARD FAILURE: {e}; stopping and disabling the proxy service.")
        run(["systemctl", "disable", "--now", SERVICE], check=False)
        raise


def service_files():
    unit = f'''[Unit]
Description=Private authenticated Hiddify proxy
Wants=network-online.target
After=network-online.target firewalld.service

[Service]
Type=simple
User={USER}
Group={USER}
StateDirectory=hiddify-private-runtime
StateDirectoryMode=0700
WorkingDirectory={RUNTIME}
Environment=LD_LIBRARY_PATH={OPT}
ExecStartPre=+{TOOL} internal-firewall
ExecStart={BIN} -D {RUNTIME} srun -c {ETC}/config.json
Restart=on-failure
RestartSec=3
TimeoutStopSec=15
UMask=0077
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
RestrictSUIDSGID=true
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
'''
    guard_unit = f'''[Unit]
Description=Verify private proxy firewall and pinned config
After={SERVICE}

[Service]
Type=oneshot
ExecStart={TOOL} guard
'''
    timer = '''[Unit]
Description=Periodic private proxy security guard

[Timer]
OnBootSec=1min
OnUnitActiveSec=30s
AccuracySec=5s

[Install]
WantedBy=timers.target
'''
    atomic_write(UNIT / SERVICE, unit, mode=0o644)
    atomic_write(UNIT / "hiddify-private-guard.service", guard_unit, mode=0o644)
    atomic_write(UNIT / TIMER, timer, mode=0o644)
    # Own the renewal timer so we do not alter existing distro-wide Certbot timer settings.
    renewal = f'''[Unit]
Description=Renew only the private Hiddify ACME certificate
Wants=network-online.target
After=network-online.target firewalld.service

[Service]
Type=oneshot
ExecStart=/usr/bin/certbot renew --cert-name {CERT_NAME} --quiet
TimeoutStartSec=600
'''
    renew_timer = f'''[Unit]
Description=Daily private Hiddify certificate renewal

[Timer]
OnCalendar=daily
RandomizedDelaySec=2h
Persistent=true

[Install]
WantedBy=timers.target
'''
    update = '''[Unit]
Description=Apply AlmaLinux security RPM updates (no automatic reboot)
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/dnf -y --refresh upgrade --security
TimeoutStartSec=3600
'''
    update_timer = '''[Unit]
Description=Daily security-only RPM updates

[Timer]
OnCalendar=daily
RandomizedDelaySec=4h
Persistent=true

[Install]
WantedBy=timers.target
'''
    for name, text in (("hiddify-private-renew.service", renewal), (RENEW_TIMER, renew_timer),
                       ("hiddify-private-security-update.service", update), (UPDATE_TIMER, update_timer)):
        atomic_write(UNIT / name, text, mode=0o644)
    selinux_restore(*(UNIT / x for x in OWNED_UNITS), TOOL, ETC, OPT, STATE, HOOK)
    run(["systemctl", "daemon-reload"])
    # Validate the unit syntax on the target system before opening any proxy ports.
    run(["systemd-analyze", "verify", *(UNIT / x for x in OWNED_UNITS)], timeout=60)


def validate_retained_certificate(domain):
    # Reuse only the dedicated Certbot lineage, with a trusted, matching certificate and key.
    for name in ("fullchain.pem", "chain.pem", "privkey.pem"):
        require((LINEAGE / name).is_file(), "Incomplete existing ACME lineage: " + name)
    cert = LINEAGE / "fullchain.pem"
    key = LINEAGE / "privkey.pem"
    san = run(["openssl", "x509", "-in", cert, "-noout", "-ext", "subjectAltName"]).stdout
    require(re.findall(r"DNS:([^,\s]+)", san) == [domain], "Existing certificate DNS names do not match requested domain.")
    run(["openssl", "verify", "-purpose", "sslserver", "-verify_hostname", domain,
         "-untrusted", LINEAGE / "chain.pem", cert])
    run(["openssl", "x509", "-in", cert, "-noout", "-checkend", "86400"])
    cert_public = run(["openssl", "x509", "-in", cert, "-noout", "-pubkey"]).stdout.strip()
    key_public = run(["openssl", "pkey", "-in", key, "-pubout"]).stdout.strip()
    require(cert_public and cert_public == key_public, "Existing certificate and private key do not match.")


def install_certificate(domain, email, reuse_certificate=False):
    if reuse_certificate:
        validate_retained_certificate(domain)
        info("Reusing verified existing ACME certificate (no new issuance).")
    else:
        info("Requesting a public TLS certificate with ACME HTTP-01.")
        run(["certbot", "certonly", "--standalone", "--preferred-challenges", "http",
             "--non-interactive", "--agree-tos", "--email", email, "--cert-name", CERT_NAME,
             "-d", domain], capture=False, timeout=600)
    require((LINEAGE / "fullchain.pem").is_file() and (LINEAGE / "privkey.pem").is_file(), "ACME certificate files missing.")
    renew_certificate(restart=False)
    hook = f'''#!/bin/sh
set -eu
[ "${{RENEWED_LINEAGE:-}}" = "{LINEAGE}" ] || exit 0
exec {TOOL} renew-certificate
'''
    HOOK.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(HOOK, hook, mode=0o755)
    check_pass("ACME certificate verified and installed" if reuse_certificate else "ACME certificate issued and installed")


def renew_certificate(restart=True):
    root_required()
    group = pwd.getpwnam(USER).pw_gid
    require((LINEAGE / "fullchain.pem").is_file() and (LINEAGE / "privkey.pem").is_file(), "Missing ACME lineage.")
    cert = (LINEAGE / "fullchain.pem").read_bytes()
    key = (LINEAGE / "privkey.pem").read_bytes()
    atomic_write(ETC / "fullchain.pem", cert, mode=0o640, gid=group)
    atomic_write(ETC / "privkey.pem", key, mode=0o640, gid=group)
    selinux_restore(ETC / "fullchain.pem", ETC / "privkey.pem")
    if restart and run(["systemctl", "is-active", "--quiet", SERVICE], check=False).returncode == 0:
        run(["systemctl", "restart", SERVICE])
        wait_listeners()


def set_bbr():
    before = {k: run(["sysctl", "-n", k]).stdout.strip() for k in
              ("net.core.default_qdisc", "net.ipv4.tcp_congestion_control")}
    write_json(STATE / "sysctl-before.json", before)
    modules = []
    for module in ("tcp_bbr", "sch_fq"):
        if run(["modprobe", module], check=False).returncode == 0:
            modules.append(module)
    require("bbr" in run(["sysctl", "-n", "net.ipv4.tcp_available_congestion_control"]).stdout.split(),
            "Running kernel lacks BBR. Check official packages for uname -r (kernel-modules / kernel-modules-extra); no replacement kernel will be installed.")
    if modules:
        atomic_write(MODULES, "\n".join(modules) + "\n", mode=0o644)
        selinux_restore(MODULES)
    atomic_write(SYSCTL, "net.core.default_qdisc = fq\nnet.ipv4.tcp_congestion_control = bbr\n", mode=0o644)
    selinux_restore(SYSCTL)
    run(["sysctl", "-p", SYSCTL])
    require(run(["sysctl", "-n", "net.ipv4.tcp_congestion_control"]).stdout.strip() == "bbr", "BBR not active.")
    require(run(["sysctl", "-n", "net.core.default_qdisc"]).stdout.strip() == "fq", "FQ default not active.")
    # Existing NIC qdisc is not forcibly replaced, to avoid disconnecting SSH.
    check_pass("Linux BBR and default FQ")


def verify_service_access():
    # Check DAC as the actual service account after restorecon, not just as installer root.
    prefix = ["runuser", "-u", USER, "--"]
    for flag, path in (("-x", BIN), ("-r", ETC / "config.json"),
                       ("-r", ETC / "fullchain.pem"), ("-r", ETC / "privkey.pem")):
        require(run(prefix + ["/usr/bin/test", flag, path], check=False, cwd="/").returncode == 0,
                "Dedicated service user cannot access " + str(path))
    result = run(prefix + ["/usr/bin/env", "LD_LIBRARY_PATH=" + str(OPT), BIN, "version"],
                 check=False, cwd="/", timeout=30)
    require(result.returncode == 0, "Dedicated service user cannot execute the core version command.")
    check_pass("Dedicated service UID can execute core and read configuration and certificate")


def wait_listeners():
    for _ in range(30):
        if run(["systemctl", "is-active", "--quiet", SERVICE], check=False).returncode == 0:
            pid = run(["systemctl", "show", "-p", "MainPID", "--value", SERVICE]).stdout.strip()
            if pid.isdigit() and int(pid) > 0:
                tests = [("-ltnp", PORT), ("-lunp", PORT), ("-lunp", AWG_PORT)]
                if all(f"pid={pid}," in run(["ss", "-H", flags, f"sport = :{port}"], check=False).stdout
                       for flags, port in tests):
                    require(P(f"/proc/{pid}/status").exists(), "Core process disappeared.")
                    uidline = next(l for l in P(f"/proc/{pid}/status").read_text().splitlines() if l.startswith("Uid:"))
                    require(int(uidline.split()[1]) == pwd.getpwnam(USER).pw_uid, "Core is not running under dedicated UID.")
                    return
        time.sleep(1)
    # Do not print journal contents, which could include credentials.
    die(f"Core did not bind all required ports under its dedicated UID. Inspect journalctl -u {SERVICE}.")


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def local_config(profile, index, port, loopback="127.0.0.1", wrong=None):
    profile = copy.deepcopy(profile)
    if index == 2:
        item = profile["endpoints"][0]
        if loopback is not None:
            item["peers"][0]["address"] = loopback
        if wrong == "psk":
            item["peers"][0]["preshared_key"] = wgpsk()
        elif wrong == "key":
            item["private_key"] = wgkey()
        cfg = {"endpoints": [item]}
    else:
        item = profile["outbounds"][index]
        if loopback is not None:
            item["server"] = loopback
        if wrong == "credential":
            item["uuid" if index == 0 else "password"] = str(uuid.uuid4()) if index == 0 else secrets.token_hex(32)
        cfg = {"outbounds": [item]}
    # For the IP tunnel, resolve requested destinations through that same tunnel. The proxy
    # transports carry destination domains to the server; only their own server name uses local DNS.
    resolver = {"type": "udp", "tag": "test-resolver", "server": "9.9.9.9", "server_port": 53,
                "detour": item["tag"]} if index == 2 else {"type": "local", "tag": "test-resolver"}
    cfg.update({"log": {"level": "error"}, "dns": {"servers": [resolver], "final": "test-resolver"},
                "inbounds": [{"type": "mixed", "tag": "local-test", "listen": "127.0.0.1", "listen_port": port}],
                "route": {"final": item["tag"], "default_domain_resolver": "test-resolver"}})
    return cfg


@contextlib.contextmanager
def test_client(profile, index, *, wrong=None, loopback="127.0.0.1", binary=BIN, work_parent=STATE):
    port = free_port()
    with tempfile.TemporaryDirectory(prefix="hiddify-accept-", dir=work_parent) as d:
        d = P(d)
        cfg = d / "client.json"
        write_json(cfg, local_config(profile, index, port, loopback, wrong), uid=os.getuid(), gid=os.getgid())
        # Each test client has exactly one outbound/endpoint and no direct fallback.
        # Process is independent of the daemon and listens on loopback only.
        with open(d / "client.log", "w", encoding="utf-8") as log:
            env = {**os.environ, "LD_LIBRARY_PATH": str(P(binary).parent)}
            proc = subprocess.Popen([str(binary), "-D", str(d), "srun", "-c", str(cfg)],
                                    stdout=log, stderr=log, env=env)
            try:
                for _ in range(60):
                    require(proc.poll() is None, "Local test client failed to start; this is NOT an authentication pass.")
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                            break
                    except OSError:
                        time.sleep(0.2)
                else:
                    die("Local test client failed to bind its mixed port.")
                yield port
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(8)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(5)


def proxied_get(port, url, *, limit=15):
    # Ignore environment proxy settings and ~/.curlrc; no direct fallback, full TLS verification.
    return run(["curl", "-q", "--silent", "--show-error", "--fail", "--noproxy", "", "--socks5-hostname",
                f"127.0.0.1:{port}", "--connect-timeout", "6", "--max-time", str(limit), url],
               check=False, timeout=limit + 5)


def socks_udp_dns(port, timeout=12):
    """Send one DNS datagram via SOCKS5 UDP ASSOCIATE; never send UDP directly to the resolver."""
    started = time.monotonic()
    def readn(sock, n):
        data = b""
        while len(data) < n:
            part = sock.recv(n-len(data))
            if not part:
                raise OSError("SOCKS5 control connection closed")
            data += part
        return data
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp, socket.create_connection(("127.0.0.1", port), timeout=timeout) as control:
            udp.bind(("127.0.0.1", 0))
            udp.settimeout(timeout)
            control.settimeout(timeout)
            control.sendall(b"\x05\x01\x00")
            if readn(control, 2) != b"\x05\x00":
                raise OSError("SOCKS5 method negotiation failed")
            control.sendall(b"\x05\x03\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", udp.getsockname()[1]))
            v, result, reserved, atyp = readn(control, 4)
            if v != 5 or result != 0 or reserved != 0:
                raise OSError("SOCKS5 UDP ASSOCIATE refused")
            if atyp == 1:
                relay = socket.inet_ntoa(readn(control, 4))
            elif atyp == 4:
                relay = socket.inet_ntop(socket.AF_INET6, readn(control, 16))
                if relay.startswith("::ffff:"):
                    relay = relay.split(":")[-1]
            elif atyp == 3:
                relay = readn(control, readn(control, 1)[0]).decode("ascii")
            else:
                raise OSError("Unknown SOCKS5 relay address type")
            relay_port = struct.unpack("!H", readn(control, 2))[0]
            if relay in ("0.0.0.0", "::"):
                relay = "127.0.0.1"
            # A local test must never send data to any relay outside loopback.
            if relay != "127.0.0.1" or not relay_port:
                raise OSError("Unexpected non-loopback UDP relay address")
            txid = secrets.randbelow(65536)
            question = b"\x07example\x03com\x00" + struct.pack("!HH", 1, 1)
            query = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + question
            header = b"\x00\x00\x00\x01" + socket.inet_aton("9.9.9.9") + struct.pack("!H", 53)
            udp.sendto(header + query, (relay, relay_port))
            data, peer = udp.recvfrom(65535)
            if peer != (relay, relay_port) or len(data) < 10 or data[:3] != b"\x00\x00\x00":
                raise OSError("Invalid SOCKS5 UDP response")
            off = 10 if data[3] == 1 else 22 if data[3] == 4 else 7 + data[4] if data[3] == 3 else 0
            if not off or len(data) < off + 12:
                raise OSError("Invalid DNS response length")
            rid, flags, _, answers, _, _ = struct.unpack("!HHHHHH", data[off:off+12])
            if rid != txid or not (flags & 0x8000) or flags & 0x000f or answers < 1:
                raise OSError("DNS response did not answer the authenticated UDP test")
        return {"ok": True, "latency_ms": round((time.monotonic()-started)*1000, 2)}
    except (OSError, ValueError, struct.error) as e:
        return {"ok": False, "error": str(e)}


@contextlib.contextmanager
def canary_server(ipv6=False):
    hits = []
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"local-canary")
        def log_message(self, *_):
            pass
    class IPv6Server(http.server.ThreadingHTTPServer):
        address_family = socket.AF_INET6
    cls = IPv6Server if ipv6 else http.server.ThreadingHTTPServer
    addr = "::1" if ipv6 else "127.0.0.1"
    srv = cls((addr, 0), Handler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        host = "[::1]" if ipv6 else "127.0.0.1"
        yield f"http://{host}:{srv.server_address[1]}/audit", hits
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(2)


def assert_no_egress(before, name):
    time.sleep(0.5)
    require(counter("outbound_original") == before, f"Unexpected public egress during {name}.")


def acceptance(profile, domain, ipv6):
    wait_listeners()
    check_pass("TCP 443, UDP 443 and UDP 51820 held by dedicated service UID")
    # Validate certificates and actual h2 negotiation, not merely a configuration field.
    h2 = run(["openssl", "s_client", "-connect", "127.0.0.1:443", "-servername", domain,
              "-alpn", "h2", "-verify_hostname", domain, "-verify_return_error"], input="", timeout=15)
    require("ALPN protocol: h2" in h2.stdout, "Actual TLS connection did not negotiate h2.")
    require("TLSv1.3" in h2.stdout or "TLSv1.3" in h2.stderr, "TLS 1.3 was not negotiated.")
    check_pass("Trusted TLS certificate, TLS 1.3 and HTTP/2 ALPN")
    with contextlib.ExitStack() as stack:
        canaries = [stack.enter_context(canary_server(False))]
        if P("/proc/net/if_inet6").exists() and socket.has_ipv6:
            canaries.append(stack.enter_context(canary_server(True)))
        # Direct independent check proves the process-UID egress ACL actually blocks local addresses.
        for url, hits in canaries:
            before = counter("denied")
            result = run(["runuser", "-u", USER, "--", "curl", "-q", "--noproxy", "*", "--max-time", "4", url],
                         check=False, timeout=8)
            require(result.returncode != 0 and not hits and counter("denied") > before,
                    "Kernel egress ACL failed against a local canary.")
        check_pass("UID-scoped nftables blocks local IPv4/IPv6 canary (when IPv6 is enabled)")
        for i, name in enumerate(("VLESS-XHTTP", "Hysteria2", "AmneziaWG")):
            with test_client(profile, i) as port:
                result = proxied_get(port, TEST_URL, limit=22)
                require(result.returncode == 0 and len(result.stdout) > 0, f"Valid {name} credential failed HTTPS end-to-end.")
                check_pass(f"{name}: authenticated HTTPS end-to-end")
                if i in (1, 2):
                    datagram = socks_udp_dns(port)
                    require(datagram["ok"], f"{name}: UDP DNS datagram test failed: {datagram.get('error', '')}")
                    check_pass(f"{name}: authenticated UDP datagram through SOCKS5 (DNS response)")
                for url, hits in canaries:
                    r = proxied_get(port, url, limit=5)
                    require(r.returncode != 0 and not hits, f"{name}: unauthorized local destination was reachable.")
                check_pass(f"{name}: local destination isolation")
            # Wrong valid-format credentials must be rejected by a running client, not by its parser.
            cases = ["credential"] if i < 2 else ["psk", "key"]
            for wrong in cases:
                # Allow previous authorized sockets to finish closing before taking the baseline.
                time.sleep(2)
                before = counter("outbound_original")
                with test_client(profile, i, wrong=wrong) as port:
                    r = proxied_get(port, TEST_URL, limit=10)
                    require(r.returncode != 0, f"{name}: invalid {wrong} obtained proxy access.")
                assert_no_egress(before, name + " invalid " + wrong)
                check_pass(f"{name}: invalid {wrong} rejected; no public egress observed")
            if ipv6:
                # A genuine IPv6 loopback connection also exercises the IPv6 listener.
                with test_client(profile, i, loopback="::1") as port:
                    require(proxied_get(port, TEST_URL, limit=22).returncode == 0,
                            f"{name}: authenticated IPv6 transport failed.")
                check_pass(f"{name}: IPv6 transport")
    # Unauthenticated HTTP/TLS requests to our own endpoint only. No third-party SNI is proxied.
    time.sleep(2)
    before = counter("outbound_original")
    run(["curl", "-q", "--noproxy", "*", "--silent", "--show-error", "--http2", "--max-time", "6", "--resolve",
         f"{domain}:443:127.0.0.1", f"https://{domain}/"], check=False, timeout=10)
    require("--proxy-http2" in run(["curl", "--help", "all"]).stdout and "HTTP2" in run(["curl", "-V"]).stdout,
            "Installed curl lacks HTTP/2 proxy test support.")
    unauthorized = run(["curl", "-q", "--noproxy", "", "--silent", "--show-error", "--fail",
                        "--proxy", f"https://{domain}:443", "--proxy-http2", "--proxytunnel", "--max-time", "8",
                        "--resolve", f"{domain}:443:127.0.0.1", TEST_URL], check=False, timeout=12)
    require(unauthorized.returncode != 0, "Unauthenticated HTTPS CONNECT succeeded.")
    # Wrong SNI sent only to our own VPS, never to an external destination.
    try:
        run(["openssl", "s_client", "-connect", "127.0.0.1:443", "-servername", "invalid.example",
             "-alpn", "h2"], check=False, input="", timeout=10)
    except subprocess.TimeoutExpired:
        pass
    assert_no_egress(before, "unauthenticated TLS/HTTP requests")
    check_pass("Unauthenticated HTTP/TLS requests did not create public egress")
    # Confirm the exact profile file parses with the pinned server core and retains all nodes/PSK.
    with tempfile.TemporaryDirectory(prefix="hiddify-parse-", dir=STATE) as d:
        src, dest = P(d) / "profile.json", P(d) / "parsed.json"
        write_json(src, profile)
        run([BIN, "-D", d, "parse", src, "-o", dest], env=core_env(), timeout=60)
        parsed = read_json(dest)
        require({x.get("type") for x in parsed.get("outbounds", [])} >= {"vless", "hysteria2"}, "Parser lost proxy nodes.")
        ep = next((x for x in parsed.get("endpoints", []) if x.get("type") == "awg"), None)
        require(ep and ep["peers"][0].get("preshared_key") == profile["endpoints"][0]["peers"][0]["preshared_key"],
                "Parser lost AWG endpoint or PSK.")
        require(ep["awg"].get("header_protection_key") == profile["endpoints"][0]["awg"]["header_protection_key"],
                "Parser lost AWG 3.x header protection.")
    check_pass("Unified client JSON parser preserves three protocols and AWG security fields")


def cleanup_owned(*, keep_cert=True, keep_profile=False):
    # Remove only resources owned by this installer; never flush host firewall or change SSH.
    for timer in (TIMER, RENEW_TIMER, UPDATE_TIMER):
        run(["systemctl", "disable", "--now", timer], check=False)
    for unit in ("hiddify-private-guard.service", "hiddify-private-renew.service", "hiddify-private-security-update.service"):
        run(["systemctl", "stop", unit], check=False)
    run(["systemctl", "disable", "--now", SERVICE], check=False)
    if run(["systemctl", "is-active", "--quiet", SERVICE], check=False).returncode == 0:
        die("Core is still active; retaining firewall and all configuration. Stop it manually.")
    for port, flags in ((443, "-ltnp"), (443, "-lunp"), (AWG_PORT, "-lunp")):
        listeners = run(["ss", "-H", flags, f"sport = :{port}"], check=False).stdout
        require("hiddify-core" not in listeners, "A Hiddify listener still exists; retaining firewall.")
    restore_host_ports()
    if run(["nft", "list", "table", "inet", TABLE], check=False).returncode == 0:
        run(["nft", "delete", "table", "inet", TABLE])
    # Restore previous sysctl only when current value is the value this deployment applied.
    if (STATE / "sysctl-before.json").is_file():
        for k, before in read_json(STATE / "sysctl-before.json").items():
            expected = {"net.core.default_qdisc": "fq", "net.ipv4.tcp_congestion_control": "bbr"}.get(k)
            if run(["sysctl", "-n", k], check=False).stdout.strip() == expected:
                run(["sysctl", "-w", f"{k}={before}"], check=False)
    for p in (HOOK, SYSCTL, MODULES, TOOL, *(UNIT / x for x in OWNED_UNITS)):
        p.unlink(missing_ok=True)
    for p in (ETC, OPT, RUNTIME):
        if p.is_dir():
            shutil.rmtree(p)
    if not keep_profile:
        PROFILE.unlink(missing_ok=True)
    run(["systemctl", "daemon-reload"], check=False)
    run(["userdel", USER], check=False)
    run(["groupdel", USER], check=False)
    if not keep_cert and LINEAGE.exists():
        run(["certbot", "delete", "--cert-name", CERT_NAME, "--non-interactive"], check=False, timeout=60)


def deploy(args):
    RESULTS.clear()
    system_preflight(reuse_certificate=args.reuse_certificate)
    domain = validate_domain(args.domain or input("Owned domain: "))
    email = validate_email(args.email or input("ACME contact email: "))
    install_dependencies()
    ip, ipv6 = dns_preflight(domain)
    zones = firewall_zones(ip, ipv6)
    # All destructive actions are restricted to freshly created, uniquely named resources.
    # State marker is created only after preflight; pre-existing resources cause a hard refusal.
    STATE.mkdir(mode=0o700)
    write_json(STATE / "deployment.json", {"domain": domain, "ipv4": ip, "ipv6": ipv6,
                                           "version": VERSION, "installer": INSTALLER_VERSION,
                                           "firewalld_zones": zones, "status": "installing"})
    started = time.time()
    try:
        run(["useradd", "--system", "--user-group", "--no-create-home", "--shell", shutil.which("nologin") or "/usr/sbin/nologin", USER])
        gid = pwd.getpwnam(USER).pw_gid
        mkdir_exact(ETC, 0o750, gid=gid)
        shutil.copyfile(P(__file__).resolve(), TOOL)
        os.chmod(TOOL, 0o755)
        download_core()
        set_bbr()
        add_host_ports(["80/tcp"])
        install_certificate(domain, email, reuse_certificate=args.reuse_certificate)
        keys = {"uuid": str(uuid.uuid4()), "hy2": secrets.token_hex(32), "path": "/" + secrets.token_hex(12),
                "server_private": wgkey(), "client_private": wgkey(), "psk": wgpsk()}
        keys["server_public"] = wgpub(keys["server_private"])
        keys["client_public"] = wgpub(keys["client_private"])
        config, profile = build_configs(domain, ip, ipv6, keys, awg_options())
        write_json(ETC / "config.json", config, mode=0o640, gid=gid)
        atomic_write(STATE / "config.sha256", hashlib.file_digest((ETC / "config.json").open("rb"), "sha256").hexdigest() + "\n")
        # Save the client file outside the daemon's readable paths; never print private keys.
        write_json(STATE / "candidate-client.json", profile)
        set_gate(True)
        add_host_ports(["443/tcp", "443/udp", f"{AWG_PORT}/udp"])
        check_host_ports()
        service_files()
        verify_service_access()
        info("Starting core with external protocol ports gated. Running mandatory local acceptance tests.")
        run(["systemctl", "start", SERVICE], timeout=90)
        acceptance(profile, domain, ipv6)
        # Certificate auto-renewal is separate from core releases. The core stays pinned.
        # Reuse an already active packaged Certbot timer; otherwise enable only our own renewal timer.
        if not (run(["systemctl", "is-active", "--quiet", "certbot-renew.timer"], check=False).returncode == 0 and
                run(["systemctl", "is-enabled", "certbot-renew.timer"], check=False).stdout.strip() == "enabled"):
            run(["systemctl", "enable", "--now", RENEW_TIMER], timeout=60)
        if not args.no_security_updates:
            # Existing DNF Automatic installations are not modified, and duplicate timers are avoided.
            existing = [f"dnf-automatic{suffix}.timer" for suffix in ("", "-install", "-download", "-notifyonly")]
            if any(run(["systemctl", "is-active", "--quiet", name], check=False).returncode == 0 or
                   run(["systemctl", "is-enabled", name], check=False).stdout.strip() in {"enabled", "enabled-runtime"}
                   for name in existing):
                info("Existing DNF Automatic timer found; retaining its current update policy.")
            else:
                run(["systemctl", "enable", "--now", UPDATE_TIMER], timeout=60)
        write_json(PROFILE, profile)
        (STATE / "candidate-client.json").unlink(missing_ok=True)
        # Open gate only after every mandatory local acceptance has passed.
        set_gate(False)
        run(["systemctl", "enable", SERVICE], timeout=60)
        run(["systemctl", "enable", "--now", TIMER], timeout=60)
        wait_listeners()
        guard()
        meta = read_json(STATE / "deployment.json")
        meta["status"] = "local-acceptance-passed"
        write_json(STATE / "deployment.json", meta)
        write_json(REPORT, {"version": VERSION, "installer": INSTALLER_VERSION, "local_tests": RESULTS, "elapsed_seconds": round(time.time() - started),
                            "external_dmit_check": "PENDING_MANUAL", "external_gfw_test": "PENDING_MANUAL",
                            "app_import_on_target_device": "PENDING_MANUAL", "public_ip": ip, "ipv6": ipv6})
        info("LOCAL ACCEPTANCE PASSED. External DMIT and real-line testing are still required.")
        info(f"Client file: {PROFILE} (contains credentials; transfer privately via SSH/SCP).")
        info(f"Report: {REPORT}")
        info(f"DMIT official external check: {DMIT}")
        info("Do not publish the client JSON. Import it as a local profile in Hiddify App v6.0.0.")
        info(f"Check status: sudo {TOOL} status")
        info(f"Repeat gated acceptance: sudo {TOOL} audit")
    except BaseException:
        info("Deployment failed. Stopping services and rolling back installer-owned resources.")
        with contextlib.suppress(Exception):
            write_json(REPORT, {"version": VERSION, "installer": INSTALLER_VERSION, "status": "FAILED", "local_tests": RESULTS,
                                "external_dmit_check": "NOT_RUN", "external_gfw_test": "NOT_RUN"})
        try:
            cleanup_owned(keep_cert=True)
            # Save only report and metadata, not the client credentials from failed installation.
            (STATE / "candidate-client.json").unlink(missing_ok=True)
            meta = read_json(STATE / "deployment.json")
            meta["status"] = "rolled-back"
            write_json(STATE / "deployment.json", meta)
        except Exception as e:
            info(f"Rollback incomplete: {e}. Keep firewall closed and inspect service state.")
        info("DNF dependency packages, EPEL/CRB and the issued ACME certificate may remain. See README for retry steps.")
        raise


def audit():
    RESULTS.clear()
    root_required()
    require(PROFILE.is_file() and (STATE / "deployment.json").is_file(), "No completed deployment found.")
    meta = read_json(STATE / "deployment.json")
    require(meta.get("status") in {"local-acceptance-passed", "audit-failed"}, "Deployment is not in a recoverable state.")
    # Stop guard timer during deliberate firewall changes; existing sessions may be interrupted.
    run(["systemctl", "stop", TIMER])
    run(["systemctl", "stop", "hiddify-private-guard.service"], check=False)
    try:
        verify_files()
        guard()
        set_gate(True)
        run(["systemctl", "restart", SERVICE], timeout=90)
        acceptance(read_json(PROFILE), meta["domain"], meta.get("ipv6"))
        set_gate(False)
        guard()
        write_json(REPORT, {"version": VERSION, "installer": INSTALLER_VERSION, "local_tests": RESULTS,
                            "external_dmit_check": "PENDING_MANUAL", "external_gfw_test": "PENDING_MANUAL",
                            "app_import_on_target_device": "PENDING_MANUAL", "public_ip": meta["ipv4"], "ipv6": meta.get("ipv6")})
        meta["status"] = "local-acceptance-passed"
        write_json(STATE / "deployment.json", meta)
        run(["systemctl", "enable", SERVICE])
        run(["systemctl", "enable", "--now", TIMER])
        info("Repeat local acceptance PASSED; external DMIT verification still required.")
    except BaseException:
        # Fail closed on unsuccessful revalidation: stop the proxy, do not reopen ports.
        with contextlib.suppress(Exception):
            set_gate(True)
        run(["systemctl", "disable", "--now", SERVICE], check=False)
        meta["status"] = "audit-failed"
        write_json(STATE / "deployment.json", meta)
        write_json(REPORT, {"version": VERSION, "installer": INSTALLER_VERSION, "status": "FAILED", "local_tests": RESULTS})
        info("Audit failed; proxy stopped and gate remains closed.")
        raise


def status():
    root_required()
    if not (STATE / "deployment.json").is_file():
        die("No deployment state found.")
    print(json.dumps(read_json(STATE / "deployment.json"), indent=2))
    if REPORT.exists():
        print(REPORT.read_text())
    run(["systemctl", "--no-pager", "status", SERVICE], check=False, capture=False)
    run(["ss", "-ltnup"], check=False, capture=False)


def uninstall(args):
    root_required()
    require((STATE / "deployment.json").is_file(), "No installer-owned deployment state; refusing removal.")
    if not args.yes:
        require(input("Remove this private proxy and its credentials? Type REMOVE: ") == "REMOVE", "Cancelled.")
    cleanup_owned(keep_cert=not args.delete_certificate)
    shutil.rmtree(STATE)
    info("Installer-owned services, credentials and firewall removed. DNF packages and EPEL/CRB remain.")
    if not args.delete_certificate:
        info("ACME lineage retained; deploy --reuse-certificate with the same domain to reuse it.")



def benchmark(args):
    """Measure the three independent tunnels from the actual client network, not on the VPS."""
    binary = P(args.core).expanduser().resolve()
    profile_path = P(args.profile).expanduser().resolve()
    require(binary.is_file() and os.access(binary, os.X_OK), "Supply an executable Linux Hiddify Core binary with --core.")
    require(3 <= args.samples <= 100, "Samples must be between 3 and 100.")
    for url in [args.url] + ([args.download_url] if args.download_url else []):
        parsed = urlparse(url)
        require(parsed.scheme == "https" and bool(parsed.hostname) and not parsed.username and not parsed.password,
                "Benchmark targets must be HTTPS URLs without embedded credentials.")
    profile = read_json(profile_path)
    require([x.get("type") for x in profile.get("outbounds", [])] == ["vless", "hysteria2"]
            and [x.get("type") for x in profile.get("endpoints", [])] == ["awg"], "Use the generated unified client profile.")
    env = {**os.environ, "LD_LIBRARY_PATH": str(binary.parent)}
    check_core_runtime(binary, env)
    names = ["TCP-XHTTP", "QUIC-Hysteria2", "UDP-AmneziaWG"]
    results = {name: [] for name in names}
    downloads = {name: [] for name in names}
    datagrams = {name: [] for name in names}
    def probe(port, url, duration):
        result = run(["curl", "-q", "--silent", "--show-error", "--fail", "--noproxy", "", "--socks5-hostname",
                      f"127.0.0.1:{port}", "--connect-timeout", "8", "--max-time", str(duration), "--output", "/dev/null",
                      "--write-out", "%{http_code} %{time_starttransfer} %{time_total} %{size_download} %{speed_download}", url],
                     check=False, timeout=duration + 5)
        if result.returncode:
            return {"ok": False, "curl_exit": result.returncode}
        code, ttfb, total, size, speed = result.stdout.strip().split()
        return {"ok": True, "status": int(code), "ttfb_ms": round(float(ttfb) * 1000, 2),
                "total_ms": round(float(total) * 1000, 2), "bytes": int(float(size)), "mbps": round(float(speed) * 8 / 1e6, 3)}
    with contextlib.ExitStack() as stack:
        ports = [stack.enter_context(test_client(profile, i, loopback=None, binary=binary, work_parent=None)) for i in range(3)]
        # Rotate order for each round. These are warm running tunnel request tests; not independent random samples.
        for n in range(args.samples):
            for i in [(n+j) % 3 for j in range(3)]:
                r = probe(ports[i], args.url, 30)
                results[names[i]].append(r)
                info(f"Round {n+1}/{args.samples} {names[i]}: " + (f"{r['total_ms']} ms" if r['ok'] else "FAILED"))
                if args.udp_test:
                    datagrams[names[i]].append(socks_udp_dns(ports[i]))
                if args.download_url:
                    downloads[names[i]].append(probe(ports[i], args.download_url, 120))
    def summarize(rows, throughput=False):
        valid = [x for x in rows if x["ok"]]
        times = sorted(x["total_ms"] for x in valid)
        p95 = times[max(0, (95*len(times)+99)//100-1)] if times else None
        return {"samples": len(rows), "success": len(valid), "success_percent": round(100*len(valid)/len(rows), 2) if rows else None,
                "median_total_ms": statistics.median(times) if times else None, "p95_total_ms": p95,
                "median_ttfb_ms": statistics.median(x["ttfb_ms"] for x in valid) if valid else None,
                **({"median_mbps": statistics.median(x["mbps"] for x in valid) if valid else None} if throughput else {})}
    def summarize_udp(rows):
        valid = [x["latency_ms"] for x in rows if x["ok"]]
        return {"samples": len(rows), "success": len(valid), "success_percent": round(100*len(valid)/len(rows), 2),
                "median_ms": statistics.median(valid) if valid else None} if rows else None
    summary = {name: {"requests": summarize(results[name]), "udp_dns": summarize_udp(datagrams[name]),
                      "downloads": summarize(downloads[name], throughput=True) if args.download_url else None} for name in names}
    report = {"core": VERSION, "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "url": args.url, "download_url": args.download_url, "results": summary,
              "raw_requests": results, "raw_downloads": downloads, "raw_udp_dns": datagrams,
              "limitations": "One client network, one VPS, rotating sequential requests; no independent GFW attribution. Small HTTPS responses are not throughput benchmarks."}
    output = P(args.output).expanduser().resolve()
    require(not output.exists(), "Choose a new output path; refusing to overwrite benchmark data.")
    # Unlike root-owned server files, client reports should be owned by the executing client user.
    atomic_write(output, json.dumps(report, indent=2) + "\n", uid=os.getuid(), gid=os.getgid())
    print(json.dumps(summary, indent=2))
    info(f"External client-network report: {output}")


def self_test():
    # Offline static/unit tests: do not install packages, change the host, or contact the network.
    fake = {"uuid": str(uuid.uuid4()), "hy2": "fake-hy2", "path": "/test", "server_private": "server-secret",
            "server_public": "server-public", "client_private": "client-secret", "client_public": "client-public", "psk": "fake-psk"}
    awg = awg_options()
    server, client = build_configs("vpn.example.com", "203.0.113.5", None, fake, awg)
    require(len(server["inbounds"]) == 2 and len(server["endpoints"]) == 1, "Wrong server count")
    require(len(client["outbounds"]) == 2 and len(client["endpoints"]) == 1, "Wrong client count")
    require(server["inbounds"][0]["users"][0]["uuid"] == client["outbounds"][0]["uuid"], "UUID mismatch")
    require(server["inbounds"][1]["users"][0]["password"] == client["outbounds"][1]["password"], "HY2 mismatch")
    require(server["endpoints"][0]["peers"][0]["preshared_key"] == client["endpoints"][0]["peers"][0]["preshared_key"], "PSK mismatch")
    require(server["endpoints"][0]["awg"] == client["endpoints"][0]["awg"], "AWG settings mismatch")
    require(server["endpoints"][0]["peers"][0]["public_key"] == "client-public", "Incorrect server peer")
    require(client["endpoints"][0]["peers"][0]["public_key"] == "server-public", "Incorrect client peer")
    require(len(awg["header_protection_key"]) == 64 and len({awg[f"h{i}"] for i in range(1, 5)}) == 4, "Invalid AWG parameters")
    require(all(awg[f"s{i}"] >= 12 for i in range(1, 5)) and not awg["disable_cookies"], "Invalid header protection")
    require(not any(x in json.dumps(server) for x in ('"reality"', '"masquerade"', '"fallback"', '"detour"', '"insecure": true')),
            "Unexpected fallback, detour or insecure configuration")
    require(server["inbounds"][1]["ignore_client_bandwidth"], "HY2 BBR preference lost")
    require(all(x in server["route"]["rules"][0]["ip_cidr"] for x in DENY4 + DENY6), "ACL mismatch")
    require("server-secret" not in json.dumps(client) and "client-secret" not in json.dumps(server), "Private key leakage")
    require(all(not x["tls"]["insecure"] for x in client["outbounds"]), "Certificate verification disabled")
    for index in range(3):
        c = local_config(client, index, 2080)
        require(len(c.get("outbounds", [])) + len(c.get("endpoints", [])) == 1, "Test fallback detected")
        external = local_config(client, index, 2080, loopback=None)
        if index == 2:
            require(external["endpoints"][0]["peers"][0]["address"] == "203.0.113.5", "External probe rewrote peer address")
        else:
            require(external["outbounds"][0]["server"] == "vpn.example.com", "External probe rewrote server")
    closed, opened = firewall_text(123, True, True), firewall_text(123, False, True)
    require('iifname != "lo" tcp dport 443 drop' in closed and 'iifname != "lo" tcp dport 443 drop' not in opened,
            "External gate incorrect")
    require("meta skuid 123" in opened and "fib daddr type local" in opened, "Missing kernel destination guard")
    require("meta nfproto ipv6" in firewall_text(123, False, False), "Unadvertised IPv6 listener not gated")
    require("outbound_original" in opened and "ct direction reply" in opened, "Missing outbound/reply counter")
    for n in DENY4 + DENY6:
        ipaddress.ip_network(n)
    require(validate_domain("VPN.Example.COM.") == "vpn.example.com", "Domain normalization failed")
    for bad in ("127.0.0.1", "-a.example.com", "x;rm.example.com", "bad name.example.com"):
        try:
            validate_domain(bad)
        except RuntimeError:
            continue
        die("Accepted invalid domain " + bad)
    # Regression: scope-filtered iproute2 JSON can contain empty objects.
    links = [{"ifname": "eth0", "addr_info": [
        {}, {"family": "inet", "local": "8.8.8.8"}, {"local": "10.0.0.2"},
        {"address": "8.8.4.4"}, {"local": "invalid"},
        {"family": "inet6", "local": "2606:4700::1111"}, {}]}]
    require(list(assigned_global_addresses(links)) == [
        ("eth0", ipaddress.ip_address("8.8.8.8")),
        ("eth0", ipaddress.ip_address("2606:4700::1111"))],
        "iproute2 public address parsing regression")
    with tempfile.TemporaryDirectory(prefix="hiddify-payload-test-") as d:
        root = P(d)
        bundle = root / "release"
        bundle.mkdir()
        cli = bundle / "hiddify-core"
        cli.touch()
        require(release_payload(root) == (cli, None), "Standalone CLI archive rejected")
        library = bundle / "libcronet.so"
        library.touch()
        require(release_payload(root) == (cli, library), "Bundled Cronet archive rejected")
    with tempfile.TemporaryDirectory(prefix="hiddify-mode-test-") as d:
        before = os.umask(0o077)
        try:
            for name, mode in (("opt", 0o755), ("etc", 0o750), ("state", 0o700)):
                path = P(d) / name
                mkdir_exact(path, mode)
                require(path.stat().st_mode & 0o777 == mode, "Directory mode changed by umask")
        finally:
            os.umask(before)
    print("PASS: offline config construction, shared credentials, AWG fields, key isolation, ACL, gate, input validation, no external fallback, iproute2 address parsing, release payload layout, exact directory modes.")
    print("NOT TESTED: actual Hiddify binary, nftables parser, ACME, systemd, live authentication, external DMIT/GFW/app behavior.")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    subs = parser.add_subparsers(dest="command", required=True)
    p = subs.add_parser("deploy", help="One-time gated installation on a clean AlmaLinux 10 VPS")
    p.add_argument("--domain")
    p.add_argument("--email")
    p.add_argument("--reuse-certificate", action="store_true", help="Reuse the verified matching dedicated Certbot lineage")
    p.add_argument("--no-security-updates", action="store_true", help="Do not create the dedicated security RPM update timer")
    subs.add_parser("self-test", help="Offline static/unit tests without modifying the host")
    subs.add_parser("status", help="Show service and latest acceptance results")
    p = subs.add_parser("benchmark", help="External Linux client-network test; no root or TUN required")
    p.add_argument("--core", required=True, help="Path to the extracted Hiddify Core v6.0.0 binary")
    p.add_argument("--profile", required=True, help="Generated client JSON copied securely from the VPS")
    p.add_argument("--samples", type=int, default=10, help="Requests per protocol, 3-100")
    p.add_argument("--url", default=TEST_URL, help="Common HTTPS test URL")
    p.add_argument("--download-url", help="Optional common HTTPS large-file URL you are permitted to test")
    p.add_argument("--udp-test", action="store_true", help="Also measure DNS datagrams via SOCKS5 UDP ASSOCIATE")
    p.add_argument("--output", default="hiddify-benchmark.json", help="New output file")
    subs.add_parser("audit", help="Temporarily gate public ports and repeat local acceptance tests")
    p = subs.add_parser("uninstall", help="Remove only installer-owned resources")
    p.add_argument("--yes", action="store_true")
    p.add_argument("--delete-certificate", action="store_true")
    for name in ("internal-firewall", "guard", "renew-certificate"):
        subs.add_parser(name, help=argparse.SUPPRESS)
    a = parser.parse_args()
    if a.command == "self-test":
        self_test()
        return
    if a.command == "benchmark":
        benchmark(a)
        return
    root_required()
    # Internal firewall and guard commands run from systemd; do not acquire the deployment lock.
    if a.command == "internal-firewall":
        start_firewall()
        return
    if a.command == "guard":
        guard()
        return
    if a.command == "renew-certificate":
        renew_certificate()
        return
    with open("/run/lock/hiddify-private-deploy.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        {"deploy": lambda: deploy(a), "status": status, "audit": audit, "uninstall": lambda: uninstall(a)}[a.command]()


if __name__ == "__main__":
    os.umask(0o077)
    # Handle ordinary termination through the deployment rollback path. SIGKILL/power failure cannot be trapped.
    def interrupted(signum, _frame):
        raise KeyboardInterrupt(f"signal {signum}")
    signal.signal(signal.SIGTERM, interrupted)
    try:
        main()
    except KeyboardInterrupt:
        print("Interrupted; check deployment state and firewall before retrying.", file=sys.stderr)
        sys.exit(130)
    except Exception as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)
