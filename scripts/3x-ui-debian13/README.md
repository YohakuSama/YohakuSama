# Private 3x-ui deployment on Debian 13

Installer revision 1.1.2. Pinned 3x-ui v3.12.0 and bundled Xray-core v26.11.9, with release SHA-256 verification.

## Install

Run as root on a fresh Debian 13 system. The hostname must already resolve directly to the VPS. No public administration or subscription listener is enabled.

```sh
apt-get update && apt-get install -y git python3
git clone https://github.com/YohakuSama/YohakuSama.git /root/YohakuSama
cd /root/YohakuSama/scripts/3x-ui-debian13
python3 install-3x-ui-debian13.py --domain YOUR_HOSTNAME --email YOUR_ACME_EMAIL
```

The default SSH port is 22. For a different existing SSH port, pass `--ssh-port PORT`.

- VLESS XHTTP: TCP 443, TLS 1.3 / h2.
- Hysteria 2: UDP 443, TLS 1.3, QUIC BBR.
- Embedded AmneziaWG: UDP 51820, IPv4 tunnel, 3.1 engine with conservative 3.x header protection and PSK.
- ACME HTTP-01: TCP 80.
- Local-only management and relay listeners; Xray routing and freedom finalRules for destination restrictions (no independent kernel egress ACL).

Client links and credentials are written to `/root/3x-ui-private/` with private permissions. Do not publish those files. Failure diagnostics are in `/root/3x-ui-install.log`. Issued certificates are retained on rollback.

## Changes in 1.1.2

Use Python's certificate-verifying TLS socket for the local TLS 1.3/h2 handshake instead of decoding `openssl s_client` output, which may contain binary HTTP/2 application data. Decode subprocess diagnostics with explicit UTF-8 and replacement of malformed bytes. Report listener checks and TLS checks as separate stages.

## Changes in 1.1.1

Remove the invalid IPv4-mapped IPv6 CIDR (`::ffff:0:0/96`) from Xray rules. Xray normalizes mapped addresses to IPv4; the existing IPv4 deny rules still apply. Preserve credential-free routing template diagnostics in the root-only installer log.

## Verification status

The installer has been source-reviewed and syntax-checked. Deployment-time checks cover configuration persistence, listener ownership, TLS, and the generated Xray configuration. End-to-end client interoperability has not been established. This is not a claim of completed production acceptance.
