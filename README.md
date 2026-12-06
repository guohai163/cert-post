<img src="internal/admin/certpost-icon.svg" width="80" height="80" alt="CertPost">

# 证驿 CertPost

[中文](#为什么用泛域名证书) · [English](#why-use-a-wildcard-certificate) · [安装指南](INSTALL.md#部署服务端) · [Installation guide](INSTALL.md#install-the-server)

## 为什么用泛域名证书？

假设你的 NAS、相册和监控面板分别使用 `nas.example.com`、`photos.example.com` 和 `status.example.com`。一张包含 `*.example.com` 的证书就能为这三个入口提供 HTTPS。

- **给内网服务启用 HTTPS。** 只在局域网或 VPN 内可达的设备，公网证书机构无法通过 HTTP-01 访问其验证 URL。DNS-01 通过查询公网权威 DNS 上的 TXT 记录验证域名控制权，设备的 80 端口可以继续只对内开放。[Let’s Encrypt 验证方式](https://letsencrypt.org/docs/challenge-types/)
- **减少重复申请和限流。** 几十个子域名分别申请免费证书，批量上线或重装时容易集中消耗订单和签发配额。让这些服务复用同一张泛域名证书，新设备就能直接取用已有证书。Let’s Encrypt 对超额请求实行限流，配额会逐步恢复。[Let’s Encrypt 签发限额](https://letsencrypt.org/docs/rate-limits/)
- **避免在证书中公开具体主机名。** 单独为 `nas.example.com` 申请证书会把这个名字写入公开的证书透明度（CT）日志，扫描器可能据此探测服务。泛域名证书公开的是 `*.example.com` 以及证书中列出的其他名称，具体主机名可以留在内网 DNS 中。[CT 日志说明](https://letsencrypt.org/docs/ct-logs/) · [基于 CT 的扫描研究](https://netd.cs.tu-dresden.de/pub/sgnab-rctii-18.html)
- **新服务上线时沿用现有证书。** 在同一反向代理上新增 `wiki.example.com`，只需配置 DNS 和路由即可沿用已有证书。通配符覆盖一级子域名。CertPost 会把 `example.com` 单独列入同一张证书。像 `a.lab.example.com` 这样的名称则需要再为 `lab.example.com` 签发。

### CertPost 如何签发和分发证书

CertPost 是用 Go 和 SQLite 构建的单机证书管理服务。服务端集中保存 DNS 凭据，Linux 设备通过 HTTPS 拉取获授权的证书和私钥。

- **签发和续签。** 服务端通过阿里云 DNS（AliDNS）、Cloudflare 或腾讯云 DNSPod 写入并清理 `_acme-challenge` TXT 记录。按域名开启自动签发后，服务端会在到期前续签。后台显示到期时间、预计续签时间和失败后的重试时间。
- **DNS 域名和注册到期。** 在 **DNS 凭据** 中点击服务商域名数，查看该凭据可读取的域名、名称服务器、注册商和到期时间。Cloudflare 使用 Zone Read，阿里云使用 `alidns:DescribeDomains`（资源 `*`），腾讯云使用 `dnspod:DescribeDomainList`。读取服务商的注册到期时间需要相应的 Cloudflare Registrar、阿里云 `domain:QueryCommonInfo` 或腾讯云 `domain:DescribeDomainNameList` 权限。两个页面都会用公开 RDAP 补查缺失的资料，`.cn` 域名则查询 CNNIC WHOIS（TCP 43）。来自注册局的到期日期会标明来源。日期按 UTC+8 显示。[Cloudflare 域名列表](https://developers.cloudflare.com/api/resources/zones/methods/list/) · [阿里云 DNS 域名列表](https://help.aliyun.com/zh/dns/api-alidns-2015-01-09-describedomains) · [DNSPod 域名列表](https://cloud.tencent.com/document/api/1427/56172) · [IANA RDAP 服务目录](https://www.iana.org/assignments/rdap-dns) · [CNNIC 查询服务](https://www.iana.org/domains/root/db/cn.html)
- **设备部署和更新。** Go 客户端是适用于 Linux amd64 和 arm64 的单个静态可执行文件。它按次运行，适合内存有限的设备。启用定时器后，客户端每小时检查证书，每天上报心跳。配置同步后脚本即可在证书更新时重载 Nginx。升级客户端程序时，重新运行安装脚本即可保留配置和令牌。
- **授权和审计。** 每台设备按需授权。取得同一张泛域名证书的设备共享私钥，授权范围应限于需要它的设备。可在**审计记录**中按来源核对证书下载、管理员操作和吊销结果，在**安全事件**中检查登录尝试和 404 请求。

[从部署服务端到第一台设备同步证书 →](INSTALL.md#部署服务端)

![域名与证书管理界面，显示证书状态、自动续签和最近签发结果。Domains and certificates dashboard showing validity, renewal and issuance status.](docs/images/domains-and-certificates.png)

## Why use a wildcard certificate?

Suppose your NAS, photo library and monitoring dashboard use `nas.example.com`, `photos.example.com` and `status.example.com`. One certificate for `*.example.com` can serve HTTPS on all three.

- **Use HTTPS on a private network.** A public certificate authority (CA) cannot reach an HTTP-01 challenge URL on a device accessible only over your LAN or VPN. With DNS-01, the CA verifies a TXT record in public authoritative DNS. The device can keep port 80 private. [Let’s Encrypt challenge types](https://letsencrypt.org/docs/challenge-types/)
- **Make fewer orders.** Issuing a free certificate for every hostname can exhaust order or issuance limits during a rollout or a fleet rebuild. Devices can fetch an existing wildcard certificate, so adding a device costs no new order. Let’s Encrypt rate-limits excess requests and replenishes capacity over time. [Let’s Encrypt rate limits](https://letsencrypt.org/docs/rate-limits/)
- **Keep individual service names out of the certificate.** A certificate issued specifically for `nas.example.com` publishes that name in Certificate Transparency (CT) logs, where scanners can discover it. A wildcard certificate publishes `*.example.com` and any other names explicitly included. Individual hostnames can stay in private DNS. [CT logs](https://letsencrypt.org/docs/ct-logs/) · [Research on CT-based scanning](https://netd.cs.tu-dresden.de/pub/sgnab-rctii-18.html)
- **Bring a new service online with the certificate you already have.** To add `wiki.example.com` on the same reverse proxy, configure its DNS and route. A wildcard covers one level of subdomains. CertPost includes `example.com` separately on the same certificate. For deeper names such as `a.lab.example.com`, add `lab.example.com` to CertPost as well.

### How CertPost issues and distributes certificates

CertPost is a single-host certificate manager built with Go and SQLite. The server holds the DNS credentials. Linux devices fetch their authorized certificates and private keys over HTTPS.

- **Issuance and renewal.** The server creates and cleans up `_acme-challenge` TXT records through Alibaba Cloud DNS (AliDNS), Cloudflare or Tencent Cloud DNSPod. Enable automatic issuance for a domain to renew before expiry. The dashboard shows the expiry date, scheduled renewal and next retry after a failure.
- **DNS domains and registration expiry.** Select the provider domain count in **DNS credentials** to see the domains accessible to that credential, along with available name servers, registrar and expiry. Cloudflare uses Zone Read, AliDNS uses `alidns:DescribeDomains` (resource `*`), and DNSPod uses `dnspod:DescribeDomainList`. Reading registration expiry from the provider requires the corresponding Cloudflare Registrar access, Alibaba Cloud `domain:QueryCommonInfo` permission or Tencent Cloud `domain:DescribeDomainNameList` permission. Both pages use public RDAP for missing data and CNNIC WHOIS (TCP 43) for `.cn` domains. Registry dates carry a source label. Dates use UTC+8. [Cloudflare zone list](https://developers.cloudflare.com/api/resources/zones/methods/list/) · [AliDNS domain list](https://help.aliyun.com/zh/dns/api-alidns-2015-01-09-describedomains) · [DNSPod domain list](https://cloud.tencent.com/document/api/1427/56172) · [IANA RDAP bootstrap directory](https://www.iana.org/assignments/rdap-dns) · [CNNIC lookup service](https://www.iana.org/domains/root/db/cn.html)
- **Device installation and updates.** The Go client ships as one static executable for Linux amd64 or arm64 and exits after each run, keeping idle memory use low. The included timers check certificates hourly and send a daily heartbeat. A sync hook can reload Nginx when a certificate changes. Rerun the installer to upgrade the executable and keep the device’s configuration and token.
- **Access and auditing.** Grant each device the certificates it needs. Devices receiving the same wildcard certificate share its private key. In **Audit log**, filter events by source to review certificate downloads, administrator actions and revocation results. Open **Security events** to inspect login attempts and 404 requests.

[Install the server and sync your first device →](INSTALL.md#install-the-server)
