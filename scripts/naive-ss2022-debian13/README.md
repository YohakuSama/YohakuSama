Debian 13 私人双协议代理
=====================

一个 sing-box 进程监听 TCP 443 和 UDP 443。TCP 业务使用 NaïveProxy，外层是 TLS 1.3 和 HTTP/2 CONNECT。UDP 和 QUIC 业务使用原生 Shadowsocks 2022 UDP，算法为 2022-blake3-aes-128-gcm。每台设备有独立的用户名、Naïve 密码和 SS 用户密钥。SS 用户密钥配合实例身份密钥使用。

安装
----

使用带 systemd 的 Debian 13 VPS。先将域名的 A 或 AAAA 记录直接指向这台 VPS。有两类记录时，两类地址都要能访问。关闭该记录的 CDN 代理。在云安全组和主机入站防火墙放行 TCP 80、TCP 443 和 UDP 443。TCP 80 留给证书签发及自动续期。已有 Web 服务占用这些端口时，先规划端口归属。

以 root 登录，在 VPS 上执行。普通账户先进入 sudo -i。

    apt-get update && apt-get install -y git python3
    git clone --depth 1 https://github.com/YohakuSama/YohakuSama.git /opt/yohaku-home && \
        python3 /opt/yohaku-home/scripts/naive-ss2022-debian13/deploy.py install

按提示输入域名和 Let's Encrypt 邮箱。脚本安装 Debian 依赖，签发证书，在临时非特权账户下编译锁定的 sing-box 源码，检查服务器配置和出口规则，启动服务并验证本机 TLS 1.3、h2 和 UDP 监听。初次编译需要能访问 GitHub、Go 模块代理及校验服务，还需要可用磁盘和内存。重复运行保留设备凭据，重新应用配置时会短暂重启代理。已有同一仓库时，进入原目录执行 git pull --ff-only，再运行其中的脚本。

无人值守安装示例，把域名和邮箱换成你的值。

    python3 /opt/yohaku-home/scripts/naive-ss2022-debian13/deploy.py install --domain proxy.example.com --email you@example.com

连接设备
--------

默认设备叫 device1。安装完成后，在你自己的电脑上执行。将命令中的地址换成你的 SSH 登录地址。

    (umask 077 && scp root@proxy.example.com:/etc/yohaku-proxy/current/clients/device1.json ./device1.json)

将文件导入支持 Naïve 出站及 SS2022 的 sing-box 客户端。Linux 客户端若使用官方 purego 包，保留包内的 libcronet.so。用命令行启动时执行以下两行。

    sing-box check -c device1.json
    sing-box run -c device1.json

将受管应用的 HTTP 或 SOCKS5 代理设为 127.0.0.1:2080。TCP 自动走 Naïve。UDP 需要应用支持 SOCKS5 UDP ASSOCIATE。只设置浏览器 HTTP 代理不会接管整台设备的 QUIC。需要由代理解析域名时，选择 SOCKS5 远程解析。例如，在客户端启动后另开终端验证 TCP。

    curl --fail --show-error --proxy socks5h://127.0.0.1:2080 https://example.com/

客户端配置保存入口 IP，并用域名校验证书。默认选首个 IPv4，只有 AAAA 时选 IPv6。双栈站点如需指定另一个地址，改客户端两条出站的 server 字段，保留 Naïve 的 tls.server_name。VPS 更换 IP 后重新运行安装，再取一次设备配置。设备文件含凭据，只交给对应设备。SS2022 会校验时间戳，确保客户端和 VPS 的时钟同步。

管理
----

在 VPS 上以 root 执行。

    cd /opt/yohaku-home/scripts/naive-ss2022-debian13
    python3 deploy.py status
    python3 deploy.py add-device phone
    python3 deploy.py remove-device phone
    journalctl -u yohaku-proxy.service -n 80 --no-pager

新增设备的配置位于 /etc/yohaku-proxy/current/clients/phone.json。设备变化会重启代理并中断现有连接。撤销最后一台设备会停止服务并取消其开机启动。再次添加设备会恢复服务。

出口默认只允许公网 TCP 80、443 和 UDP 443。游戏、通话或非标准端口的 QUIC 需要放行业务使用的目标端口。下面的例子额外开放 UDP 3478 至 3481。参数指定完整端口列表。

    python3 deploy.py install --udp-ports 443,3478-3481

脚本把出口限制写入 sing-box 路由和专用 nftables 表，并在 /etc/nftables.conf 添加一条 include。内核按代理进程 UID 检查出口，阻止访问本机、内网及所列保留地址。服务端用指定的 Cloudflare DoH 解析器。主机安全组和主机入站放行由你管理。证书由 certbot.timer 续期，续期成功时重启该代理加载新证书。以下命令查看续期时间和服务状态。

    systemctl list-timers certbot.timer
    systemctl status yohaku-proxy.service --no-pager

卸载会删除本工具的设备凭据、配置、证书、服务、账户和出口规则。系统软件包及共用的 Certbot 定时器会保留。

    python3 deploy.py uninstall --yes

版本
----

服务端锁定 [sing-box 8c1ccdcbf110](https://github.com/SagerNet/sing-box/commit/8c1ccdcbf110c1e104a6bd9a10832497a09739d5)，编译工具链为 Go 1.26.11。首次构建核对源码提交和 Go 产物记录的版本，后续核对本地二进制 SHA-256。此构建提供 Naïve 服务端入站，客户端另用带 Naïve 出站支持的发行包。
