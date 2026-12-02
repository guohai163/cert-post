<img src="internal/admin/certpost-icon.svg" width="128" height="128" alt="证驿项目图标">

# 证驿 CertPost

单机部署的证书管理后台，使用 Go、SQLite 和 ACME DNS-01。服务端为每个域名签发根域名和泛域名共用的一张证书。Linux 客户机通过同一 HTTPS 站点拉取获授权的证书和私钥。

## 部署服务端

GitHub Actions 会在发往 `main` 的拉取请求和推送上运行 `make test`。`main` 测试通过后，服务端镜像（Linux amd64）会发布到 GitHub Container Registry。使用 `docker pull ghcr.io/guohai163/cert-post:latest` 拉取最新镜像，也可指定 `sha-<完整提交哈希>` 标签部署对应版本。

需要 Linux 主机、Docker Compose、可用的 HTTPS 反向代理，以及一个联系邮箱。先为管理站点配置初始 HTTPS 证书，然后启动本项目。Compose 默认仅向宿主机的 `127.0.0.1:8080` 映射 Web 端口。宿主机 Nginx 配置见 [deploy/nginx.conf.example](deploy/nginx.conf.example)，将示例域名和路径替换为实际值。

首次部署时，在项目目录执行以下命令。两份 secret 分别用于管理员登录和数据库加密。管理员也可自行提供至少 64 个字符的密钥文件。以下命令适用于 Linux 上默认的 Docker 用户映射，容器服务的 UID、GID 均为 10001。

```sh
install -d -m 0700 secrets
(umask 077; set -C; openssl rand -hex 32 > secrets/admin_key)
(umask 077; set -C; openssl rand -hex 32 > secrets/master_key)
sudo chgrp 10001 secrets/admin_key secrets/master_key
chmod 0440 secrets/admin_key secrets/master_key
```

如需修改宿主机端口，在项目根目录创建 `.env`。Compose 会自动读取这个文件。

```dotenv
HTTP_PORT=8080
```

```sh
docker compose up -d --build
docker compose ps
curl --fail --silent --show-error http://127.0.0.1:8080/healthz
```

健康检查成功返回 HTTP 204。使用浏览器打开反向代理的 HTTPS 地址，输入 `secrets/admin_key` 的内容。顶部可切换简体中文和 English，以及浅色、深色或跟随系统。会话有效期为 8 小时。更换管理员密钥后执行 `docker compose up -d --force-recreate server`，当前会话随进程重启失效。保管好原部署主密钥，恢复旧数据需要使用同一把主密钥。

登录限速、后台审计和客户端下载共用同一套来源 IP 解析。把 CertPost 实际看到的反向代理地址以 `/32` 或 `/128` 加入 `TRUSTED_PROXY_CIDRS`。容器看到的宿主机地址可能是 Docker 网桥网关。可信代理的 `X-Forwarded-For` 从右向左解析，到第一个非可信地址为止。只有缺少该请求头时才读取 `X-Real-IP`。Nginx 示例会覆盖这两个请求头。

Cloudflare 代理的站点需要让 Nginx 先还原访客地址。在 Nginx 的 `/etc/nginx/cloudflare-realip.conf` 中，为 Cloudflare 当前发布的每个 IPv4 和 IPv6 网段添加一条 `set_real_ip_from <网段>;`，然后启用 [Nginx 示例](deploy/nginx.conf.example) 中的 `include` 和 `real_ip_header CF-Connecting-IP;`。此拓扑下 CertPost 只需信任直接连接它的 Nginx。使用 `nginx -t` 验证配置后重载，并随 Cloudflare 网段变化维护文件。[Cloudflare 网段清单](https://www.cloudflare.com/ips/)

## 从域名到第一份证书

1. 在 **DNS 凭据** 中新增一份凭据。Cloudflare 使用 API Token，授权目标 Zone 的 Zone Read 与 DNS Edit。阿里云填写 RAM 用户的 AccessKey ID 和 Secret，授予目标域名的 `alidns:DescribeDomainRecords`、`alidns:AddDomainRecord` 和 `alidns:DeleteDomainRecord` 权限。凭据可以关联多个域名。
2. 在 **域名与证书** 中添加 `example.com` 或 `*.example.com`，填写该域名的 **ACME 联系邮箱**，并选择 DNS 凭据。使用不同邮箱的域名分别使用各自的 ACME 账户。两种域名输入都签发 `example.com` 和 `*.example.com`。带星号的名称覆盖一级子域，像 `a.b.example.com` 这样的主机可以另加 `b.example.com`。
3. 自动签发默认开启，保存后即可查看任务状态。也可关闭自动签发，再点击手动签发。签发期间需要对外访问 ACME、DNS 服务商 API 及权威 DNS。成功后页面显示证书到期和预计续签时间。失败原因和下次重试时间可在同一页查看。
4. 在 **客户机** 中建立一台客户机，勾选需要交付的证书，选择 3、6、9 或 12 个月的密钥期限。把一次性展示的密钥保存到客户机。更改授权后立即影响后续拉取。重发密钥后请同步更新该机器上的 token 文件。

### 手工下载、吊销与审计

在 **域名与证书** 中点击 **下载 ZIP**，可取得当前有效版本的 `cert.pem`、`chain.pem`、`fullchain.pem` 和 `privkey.pem`。ZIP 包含私钥。

进入域名的 **管理** 页面可以吊销当前证书。提交后立即停止分发该版本，关闭自动续签，并向原签发 CA 提交吊销。CA 确认后页面显示 **已吊销**，失败时显示下次重试时间。已经下载到客户机的文件保留在该机器上，需要在使用证书的服务中更换或移除。确认吊销后，可以手工签发新证书或重新启用自动签发。旧证书缺少签发 CA 信息且找不到原 ACME 账户时，服务端会向当前配置的 ACME CA 提交吊销。

侧栏的 **审计记录** 可查看后台登录、页面访问、管理操作、客户机证书下载和 CA 吊销结果。记录保存在 SQLite，可按来源筛选和向前翻页。**安全事件** 汇集登录成功、登录失败与 CertPost 返回的 404。登录失败显示 HTTP 状态，404 显示请求方法和路径。点击 **刷新最新记录** 可回到当前筛选的最新事件。

点击 **来源 IP** 旁的 **查询** 可展开国家、城市、ASN 和 ASN 组织。CertPost 仅在管理员点击查询时把该条记录的公网 IP 发给 [ipconfig.io](https://docs.ipconfig.io/reference)。内网等非公网 IP 在本地标记。归属结果仅供参考，并在离开页面后清除。

### Staging 联调

可在同一宿主机另建 Compose 项目，用独立数据卷和另一个 HTTPS 测试站点。测试站点的反向代理指向 8081，选择自己控制的测试域名及对应 DNS 凭据。测试首签、手动续签、客户机同步完成后，再在正式管理站点录入生产域名。

```sh
HTTP_PORT=8081 ACME_DIRECTORY=https://acme-staging-v02.api.letsencrypt.org/directory \
  docker compose -p certpanel-staging up -d --build
```

Staging 会实际修改测试域名的 DNS TXT 记录。签出的证书使用测试 CA，公众浏览器会提示不受信任。正式部署使用 Compose 默认的生产 CA 地址。

## 使用 HTTPS 安装 Linux 客户机

服务端镜像包含 Linux x86_64 和 ARM64 的静态客户端。以下命令在客户机上以 root 执行。可直接以 root 登录，或用 `sudo -i` 进入 root shell。后台的 **客户机 → 安装客户端** 会显示此站点的 HTTPS 安装命令。

### 安装依赖

**Ubuntu / Debian**

```sh
apt-get update && apt-get install -y curl ca-certificates
```

**CentOS Stream / RHEL / Rocky Linux / AlmaLinux**

```sh
dnf install -y ca-certificates /usr/bin/curl
```

**CentOS Linux 7**

CentOS Linux 7 已停止维护。此命令需要可用的软件源。[CentOS 生命周期](https://centos.org/cl-vs-cs/)

```sh
yum install -y curl ca-certificates
```

**Alpine Linux**

```sh
apk add --no-cache curl ca-certificates
```

### 下载、配置和首次同步

将示例地址替换为 CertPost 的 HTTPS 站点。

```sh
(
  set -e
  certpost_url='https://certs.example.com'
  installer=$(mktemp)
  trap 'rm -f "$installer"' EXIT
  status=$(curl -q -fsS --connect-timeout 15 --max-time 60 \
    -w '%{http_code}' -o "$installer" "$certpost_url/downloads/install.sh")
  [ "$status" = 200 ] && [ -s "$installer" ] || exit 1
  sh "$installer" "$certpost_url"
)
```

安装脚本根据客户端架构下载二进制，生成 `/etc/cert-client/config.yaml`，并在运行 systemd 的主机上安装服务和定时器。重复安装会保留已有配置和 token 文件。把后台生成的客户机密钥写入 `/etc/cert-client/token`，编辑配置后执行首次同步。

```sh
vi /etc/cert-client/config.yaml
vi /etc/cert-client/token
/usr/local/bin/cert-client sync
/usr/local/bin/cert-client heartbeat
```

升级时可以继续编辑现有的 `/etc/cert-client/config.json`。两种默认配置同时存在时优先使用 YAML，也可用 `cert-client sync -config /绝对路径` 显式选择。

### 启用定时同步和每日心跳

首次同步成功后，在使用 systemd 的 Ubuntu、Debian、CentOS Stream、RHEL 及其衍生发行版上启用定时器。日志可通过 `journalctl -u cert-client.service` 查看。

```sh
systemctl enable --now cert-client.timer cert-client-heartbeat.timer
systemctl list-timers cert-client.timer cert-client-heartbeat.timer
```

在使用 OpenRC 的 Alpine Linux 上启用 `crond`。

```sh
rc-update add crond default
rc-service crond start
```

在 CentOS Linux 7 上使用 `cronie`。

```sh
yum install -y cronie
systemctl enable crond
systemctl start crond
```

使用 cron 时，运行 `crontab -e`，把下面的任务加入 root 的 crontab。同步后脚本若调用 `nginx` 或 `kubectl`，请使用绝对路径或在脚本中设置 `PATH`。

```cron
0 * * * * /usr/local/bin/cert-client sync
5 0 * * * /usr/local/bin/cert-client heartbeat
```

已有客户机可重新运行 HTTPS 安装脚本升级，再启用每日心跳。**客户机** 列表显示服务器最后收到心跳的时间（UTC+8）。超过 48 小时未连接会标红。尚未发送过心跳的客户机从登记起计时，升级前已登记的客户机从服务端升级起计时。

### 设置证书路径和同步后脚本

默认证书及私钥位于 `/var/lib/cert-client/<根域名>/current/`。通过 `output_dir` 可以修改这个基目录。通过 `deployments` 可以按域名指定具体文件的绝对路径。可选文件包括 `cert`、`chain`、`fullchain` 和 `privkey`。以下配置适用于由 root 启动的 Nginx。完整配置及 Kubernetes TLS Secret 更新示例见 [config.example.yaml](deploy/client/config.example.yaml)。

```yaml
server_url: https://certs.example.com
token_file: /etc/cert-client/token
output_dir: /var/lib/cert-client
deployments:
  example.com:
    fullchain: /etc/nginx/tls/example.com/fullchain.pem
    privkey: /etc/nginx/tls/example.com/privkey.pem
post_sync: |
  nginx -t && nginx -s reload
```

同步前创建自定义路径的父目录，例如 `sudo install -d -m 0750 /etc/nginx/tls/example.com`。客户端会将指定路径替换为指向 `current/` 对应文件的符号链接，文件权限为 `0600`，消费者需要有权访问源目录和文件。Nginx 的 `ssl_certificate` 与 `ssl_certificate_key` 应引用所选路径。首次配置 Nginx 可先省略 `post_sync`，同步证书后再配置并加载 Nginx。

如果使用 systemd，先运行 `sudo systemctl edit cert-client.service`，按实际路径添加写权限，再启动定时器。以下目录应预先创建。`output_dir` 使用默认值时已具备写权限。

```ini
[Service]
ReadWritePaths=/etc/nginx/tls/example.com
ReadWritePaths=-/var/log/nginx -/var/cache/nginx -/var/lib/nginx -/run/nginx.pid
```

第二行路径用于 Nginx 配置检查，请根据实际日志、缓存和 PID 文件位置调整。

客户端先下载并校验同批次证书，再切换各域名的 `current` 并更新部署链接。证书版本或部署链接有更新时，`post_sync` 由本机的 `/bin/sh -ec` 执行一次，超时为两分钟。脚本失败会在下一次成功同步时重试，即使证书版本相同。未获授权或尚未签发的域名不会写入部署路径。客户端会保留本机已有的版本文件和部署链接，均可由部署方按需清理。

直接运行服务端二进制时，先用 `make clients` 构建 Linux 客户端。服务端默认从工作目录的 `build/` 提供客户端二进制，也可通过 `CLIENT_DOWNLOAD_DIR` 指定目录。

## 客户机 API

以下端点均要求 `Authorization: Bearer <客户机密钥>`，请求应经 HTTPS 反向代理。响应设置为禁止缓存。

| 方法与路径 | 成功响应 |
| --- | --- |
| `GET /api/v1/certificates` | JSON 对象的 `certificates` 数组，列出获授权且已签发、仍有效的 `id`、`domain`、`version`、`expires_at` |
| `GET /api/v1/certificates/{id}/bundle` | 同一版本的上述元数据以及 `cert_pem`、`chain_pem`、`fullchain_pem`、`privkey_pem` |
| `POST /api/v1/heartbeat` | 记录服务端收到心跳的时间，返回 HTTP 204。请求体留空 |

版本是叶证书 DER 的 SHA-256 十六进制摘要。有效客户机查询尚未签发、已过期或未获授权的证书时返回 404。客户机密钥无效、过期或吊销时返回 401。密钥到期时间按管理后台的 UTC+8 自然月计算，目标月份天数不足时取月末。

## 备份与恢复

SQLite 数据位于 Compose 的 `cert-data` 命名卷内。DNS 凭据、ACME 账户私钥及证书包用独立主密钥加密。只备份数据库无法恢复私钥。请将同一部署的 `secrets/master_key` 放入独立的密钥备份，管理员密钥可以重新配置。

下面使用离线备份，先停服务再归档整个卷，包含 SQLite 的 WAL 文件。当前目录的备份文件名可自行替换。

```sh
docker compose stop server
(umask 077; docker compose run --rm --no-deps -T --entrypoint tar server -czf - -C /data . > cert-data.tar.gz)
docker compose start server
```

在新的部署目录准备好原主密钥、管理员密钥和 `.env`。对一个**新的空数据卷**，执行以下命令恢复。以服务用户解包可以保留服务对文件的读写权限。

```sh
docker compose build server
docker compose run --rm --no-deps -T --entrypoint tar server -xzf - -C /data < cert-data.tar.gz
docker compose up -d
```

登录后核对域名、证书到期时间和授权关系，再从一台已授权客户机执行同步。服务启动会校验主密钥与数据库是否匹配。同一个数据目录只允许运行一个服务实例。

## 开发与验证

使用 Go 1.26 及 C 编译器构建服务端，SQLite 驱动使用 CGO。客户端使用 Go 标准库、YAML 解析库及项目共享的证书格式。执行 `make test` 运行所有 Go 包的测试。执行 `make server clients` 生成服务端及两种 Linux 架构的客户端到 `build/`。

直接运行服务端时可设置 `LISTEN_ADDR`（默认 `127.0.0.1:8080`）、`DATA_DIR`、`ADMIN_KEY_FILE`、`MASTER_KEY_FILE` 和 `ACME_DIRECTORY`。升级旧数据库时，服务会沿用已有 ACME 账户的邮箱，或用原 `ACME_EMAIL` 补齐旧域名。仍缺少邮箱的域名可在后台补齐后继续签发。浏览器管理会话要求 HTTPS。
