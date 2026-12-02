<img src="internal/admin/certpost-icon.svg" width="128" height="128" alt="证驿项目图标">

# 证驿 CertPost

单机部署的中文证书管理后台，使用 Go、SQLite 和 ACME DNS-01。服务端为每个域名签发根域名和泛域名共用的一张证书。Linux 客户机通过同一 HTTPS 站点拉取获授权的证书和私钥。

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

健康检查成功返回 HTTP 204。使用浏览器打开反向代理的 HTTPS 地址，输入 `secrets/admin_key` 的内容。会话有效期为 8 小时。更换管理员密钥后执行 `docker compose up -d --force-recreate server`，当前会话随进程重启失效。保管好原部署主密钥，恢复旧数据需要使用同一把主密钥。

登录限速默认按直接连接的来源地址计算。如需区分反向代理后的访问者，将 `TRUSTED_PROXY_CIDRS` 设置为服务端实际看到的代理来源 IP 的 /32 或 /128，并让代理覆盖 `X-Real-IP`。容器看到的宿主机来源地址可能是 Docker 网桥网关。

## 从域名到第一份证书

1. 在 **DNS 凭据** 中新增一份凭据。Cloudflare 使用 API Token，授权目标 Zone 的 Zone Read 与 DNS Edit。阿里云填写 RAM 用户的 AccessKey ID 和 Secret，授予目标域名的 `alidns:DescribeDomainRecords`、`alidns:AddDomainRecord` 和 `alidns:DeleteDomainRecord` 权限。凭据可以关联多个域名。
2. 在 **域名与证书** 中添加 `example.com` 或 `*.example.com`，填写该域名的 **ACME 联系邮箱**，并选择 DNS 凭据。使用不同邮箱的域名分别使用各自的 ACME 账户。两种域名输入都签发 `example.com` 和 `*.example.com`。带星号的名称覆盖一级子域，像 `a.b.example.com` 这样的主机可以另加 `b.example.com`。
3. 自动签发默认开启，保存后即可查看任务状态。也可关闭自动签发，再点击手动签发。签发期间需要对外访问 ACME、DNS 服务商 API 及权威 DNS。成功后页面显示证书到期和预计续签时间。失败原因和下次重试时间可在同一页查看。
4. 在 **客户机** 中建立一台客户机，勾选需要交付的证书，选择 3、6、9 或 12 个月的密钥期限。把一次性展示的密钥保存到客户机。更改授权后立即影响后续拉取。重发密钥后请同步更新该机器上的 token 文件。

### Staging 联调

可在同一宿主机另建 Compose 项目，用独立数据卷和另一个 HTTPS 测试站点。测试站点的反向代理指向 8081，选择自己控制的测试域名及对应 DNS 凭据。测试首签、手动续签、客户机同步完成后，再在正式管理站点录入生产域名。

```sh
HTTP_PORT=8081 ACME_DIRECTORY=https://acme-staging-v02.api.letsencrypt.org/directory \
  docker compose -p certpanel-staging up -d --build
```

Staging 会实际修改测试域名的 DNS TXT 记录。签出的证书使用测试 CA，公众浏览器会提示不受信任。正式部署使用 Compose 默认的生产 CA 地址。

## 安装 Linux 客户机

在构建机执行 `make clients` 生成两个静态二进制，或用 Docker 的 clients 构建目标导出。

```sh
docker build --target clients --output type=local,dest=build .
```

将目标架构的二进制、配置示例和 systemd 单元复制到客户机。以下为 amd64 安装步骤，arm64 使用 `cert-client-linux-arm64`。配置文件中的 `server_url` 填管理站点的 HTTPS 地址，`token` 文件写入该机器的一次性密钥。

```sh
sudo install -m 0755 build/cert-client-linux-amd64 /usr/local/bin/cert-client
sudo install -d -m 0700 /etc/cert-client
sudo install -m 0600 deploy/client/config.example.json /etc/cert-client/config.json
sudo install -m 0600 /dev/null /etc/cert-client/token
sudoedit /etc/cert-client/config.json /etc/cert-client/token
sudo /usr/local/bin/cert-client sync -config /etc/cert-client/config.json
sudo install -m 0644 deploy/client/cert-client.service deploy/client/cert-client.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now cert-client.timer
```

默认输出目录为 `/var/lib/cert-client`，服务可以引用 `/var/lib/cert-client/example.com/current/fullchain.pem` 和同目录的 `privkey.pem`。[Nginx 引用示例](deploy/client/nginx-certificate.conf)

`reload_command` 是本机可执行文件及参数组成的 JSON 数组。留空或删除该字段即可只同步文件。配置 Nginx 时，可先留空并手动同步，安装 Nginx 配置、执行 `nginx -t` 和首次加载后，再填写 `["/usr/bin/systemctl","reload","nginx"]`。如需改变 systemd 下的输出目录，请预先创建该目录，并为服务添加 `ReadWritePaths=/实际目录`。

定时器每小时触发一次。执行 `journalctl -u cert-client.service` 查看同步和重载错误。新版本会写入独立目录，全部下载并校验后逐域切换 `current`，最后只执行一次重载。旧版本文件继续保存在本机，可由部署方按保留期清理。吊销客户机仅阻止后续下载。

## 客户机 API

两个端点均要求 `Authorization: Bearer <客户机密钥>`，请求应经 HTTPS 反向代理。响应设置为禁止缓存。

| 方法与路径 | 成功响应 |
| --- | --- |
| `GET /api/v1/certificates` | JSON 对象的 `certificates` 数组，列出获授权且已签发、仍有效的 `id`、`domain`、`version`、`expires_at` |
| `GET /api/v1/certificates/{id}/bundle` | 同一版本的上述元数据以及 `cert_pem`、`chain_pem`、`fullchain_pem`、`privkey_pem` |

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

使用 Go 1.26 及 C 编译器构建服务端，SQLite 驱动使用 CGO。客户端只依赖 Go 标准库及项目共享的证书格式。执行 `make test` 运行所有 Go 包的测试。执行 `make server clients` 生成服务端及两种 Linux 架构的客户端到 `build/`。

直接运行服务端时可设置 `LISTEN_ADDR`（默认 `127.0.0.1:8080`）、`DATA_DIR`、`ADMIN_KEY_FILE`、`MASTER_KEY_FILE` 和 `ACME_DIRECTORY`。升级旧数据库时，服务会沿用已有 ACME 账户的邮箱，或用原 `ACME_EMAIL` 补齐旧域名。仍缺少邮箱的域名可在后台补齐后继续签发。浏览器管理会话要求 HTTPS。
