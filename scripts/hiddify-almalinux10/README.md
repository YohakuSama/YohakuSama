# Hiddify 私有部署脚本

版本：2.0.3-almalinux10。目标系统：全新 AlmaLinux 10.x Minimal，SELinux Enforcing，systemd，原生公网 IPv4（可选原生 IPv6）。

## 部署

先将自有域名 A 记录直接解析至 VPS 公网 IPv4；启用 IPv6 时才设置对应 AAAA。服务商安全组需允许 TCP 80、443 和 UDP 443、51820，并保留 SSH。

在 VPS 执行：

```bash
sudo dnf install -y git python3
git clone --depth 1 https://github.com/YohakuSama/YohakuSama.git
cd YohakuSama/scripts/hiddify-almalinux10
sha256sum -c SHA256SUMS
python3 hiddify-private-deploy.py self-test
sudo python3 hiddify-private-deploy.py deploy
```

按提示输入域名和证书联系邮箱。脚本不使用第三方回落或公开订阅，不关闭 SELinux，也不替换内核。部署候选包括 VLESS XHTTP HTTP/2 TLS、AmneziaWG 和 Hysteria 2。固定核心发行版及校验值见源码。

### 2.0.1 修复

兼容 iproute2 地址列表中的空对象，统一 DNS 和防火墙接口地址解析。仍然严格验证公网 DNS 指向本机真实地址，不接受对端地址或 CDN 地址。

### 2.0.2 修复

按照 v6.0.0 官方 CLI 发布流水线识别发行包。glibc 版本无需强制附带 libcronet.so；如归档附带该库则校验并安装。安装前仍须验证上游归档 SHA-256、ELF 依赖及核心版本。运行期间验证实际安装文件，拒绝新增或篡改动态库。

### 2.0.3 修复

在 umask 077 下显式设置程序目录 0755 和配置目录 0750，保留状态目录 0700 和私钥 0640。启动前以专用服务 UID 检查执行和读取权限。

失败后保留有效 ACME 证书的重试方式：

```bash
sudo python3 hiddify-private-deploy.py uninstall --yes
sudo python3 hiddify-private-deploy.py deploy --reuse-certificate --domain YOUR_DOMAIN --email YOUR_EMAIL
```

仅在已有匹配的专用证书时使用 `--reuse-certificate`，脚本验证证书信任链、域名、有效期及私钥匹配，不重新申请证书。

## 客户端及维护

成功安装后，客户端配置在 `/root/hiddify-private-client.json`。通过自己的 SSH/SCP 私密传输后，在 Hiddify App 中从本地文件导入。不得提交配置、证书、私钥或认证信息至本公开仓库。

```bash
sudo hiddify-private-deploy status
sudo hiddify-private-deploy audit
sudo hiddify-private-deploy uninstall
```

audit 会暂时关闭代理公网端口并中断已有连接。卸载不移除系统依赖软件包。

## 验收状态

见 TEST-REPORT.txt。本版本已通过本地静态检查和模拟回归测试，尚未通过真实 AlmaLinux VPS、真实 Hiddify 握手、客户端导入和 GFW 线路测试。脚本自带离线 self-test 与目标 VPS 运行验收。独立模拟回归测试源文件未在此目录发布。

DMIT 外部检测须在目标 VPS 部署后独立完成：
https://abuse-team-cloudflare-reverse-proxy.dmit.com/

若外部检测异常，立即停止并禁用服务：
`sudo systemctl disable --now hiddify-private.service`

不将本机自检视为 DMIT 合规或抗封锁能力的保证。
