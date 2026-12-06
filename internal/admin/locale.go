package admin

import (
	"fmt"
	"net/http"
	"strings"

	"golang.org/x/text/language"
)

const languageCookie = "__Host-cert-language"

var languages = language.NewMatcher([]language.Tag{language.SimplifiedChinese, language.English})

func supportedLang(lang string) bool {
	return lang == "zh-CN" || lang == "en"
}

func requestLang(r *http.Request) string {
	if r.Method == http.MethodGet {
		if lang := r.URL.Query().Get("lang"); supportedLang(lang) {
			return lang
		}
	}
	if c, err := r.Cookie(languageCookie); err == nil && supportedLang(c.Value) {
		return c.Value
	}
	if _, index := language.MatchStrings(languages, r.Header.Get("Accept-Language")); index == 1 {
		return "en"
	}
	return "zh-CN"
}

func translate(lang, text string, args ...any) string {
	if lang == "en" {
		if english, ok := englishText[text]; ok {
			text = english
		} else if names, ok := strings.CutPrefix(text, "请先为以下域名更换凭据："); ok {
			text = "Change the credentials for these domains first: " + strings.ReplaceAll(names, "、", ", ")
		}
	}
	if len(args) > 0 {
		return fmt.Sprintf(text, args...)
	}
	return text
}

func dnsProviderName(lang, provider string) string {
	switch provider {
	case "cloudflare":
		return "Cloudflare"
	case "alidns":
		return translate(lang, "阿里云 DNS")
	case "dnspod":
		return translate(lang, "腾讯云 DNSPod")
	default:
		return provider
	}
}

func translateResult(lang, result string) string {
	if lang == "en" {
		if last := strings.LastIndex(result, "，"); last >= 0 {
			reason, retry := result[:last], result[last+len("，"):]
			if date, ok := strings.CutSuffix(retry, " 重试"); ok {
				return translate(lang, reason) + " · " + translate(lang, "%s 重试", date)
			}
		}
	}
	return translate(lang, result)
}

var englishText = map[string]string{
	"管理员登录": "Administrator sign-in",
	"使用部署时配置的管理密钥进入控制台。": "Use the admin key configured on the server to sign in.",
	"管理密钥":         "Admin key",
	"登录控制台":        "Sign in",
	"操作未完成":        "Action failed",
	"返回列表":         "Back to list",
	"跳转到内容":        "Skip to content",
	"管理导航":         "Admin navigation",
	"域名与证书":        "Domains & certificates",
	"DNS 凭据":       "DNS credentials",
	"客户机":          "Clients",
	"管理员":          "Administrator",
	"退出":           "Sign out",
	"控制台":          "Workspace",
	"版本 %s":        "Version %s",
	"添加域名":         "Add domain",
	"添加凭据":         "Add credential",
	"创建客户机":        "Create client",
	"保存 %s 的客户机密钥": "Save the client key for %s",
	"此密钥仅展示一次，请保存至客户机的密钥文件。": "Copy this key to the token file on the client. It is shown once.",
	"证书统计":         "Certificate summary",
	"托管域名":         "Managed domains",
	"有效证书":         "Valid certificates",
	"签发队列":         "Issuance queue",
	"证书列表":         "Certificates",
	"域名与覆盖范围":      "Domain and coverage",
	"域名注册到期":       "Domain registration expiry",
	"剩余不到 6 个月":    "Under 6 months left",
	"剩余不到 1 个月":    "Under 1 month left",
	"到期时间未知":       "Expiry unknown",
	"证书状态":         "Certificate status",
	"续签计划":         "Renewal",
	"最近签发":         "Last issuance",
	"操作":           "Actions",
	"有效":           "Valid",
	"已过期":          "Expired",
	"待签发":          "Pending issuance",
	"已吊销":          "Revoked",
	"到期":           "Expires",
	"配置 ACME 联系邮箱": "Set ACME contact email",
	"自动续签":         "Automatic renewal",
	"等待首次签发":       "Awaiting first issuance",
	"手动签发":         "Manual issuance",
	"签发中":          "Issuing",
	"已排队":          "Queued",
	"管理 %s":        "Manage %s",
	"管理":           "Manage",
	"签发":           "Issue",
	"暂无托管域名":       "No managed domains",
	"选择 DNS 凭据并添加域名，即可申请根域名和泛域名证书。": "Select a DNS credential and add a domain to issue an apex and wildcard certificate.",
	"添加第一个域名": "Add your first domain",
	"先添加 DNS 凭据，再绑定要签发证书的域名。": "Add a DNS credential, then link the domain you want to issue a certificate for.",
	"配置 DNS 凭据":   "Set up DNS credentials",
	"已保存的 DNS 凭据": "Saved DNS credentials",
	"凭据名称":        "Credential name",
	"服务商":         "Provider",
	"绑定域名":        "Linked domains",
	"阿里云 DNS":     "Alibaba Cloud DNS",
	"腾讯云 DNSPod":  "Tencent Cloud DNSPod",
	"暂无 DNS 凭据":   "No DNS credentials",
	"添加服务商凭据，用于在域名验证期间管理 TXT 记录。": "Add a provider credential to manage TXT records for domain validation.",
	"添加第一份凭据": "Add your first credential",
	"客户机授权":   "Client access",
	"可拉取的证书":  "Available certificates",
	"密钥状态":    "Key status",
	"到期时间":    "Expiration",
	"尚未授权":    "No grants",
	"暂无客户机":   "No clients",
	"为部署证书的主机分配密钥，并选择它可以拉取的域名。": "Create a key for a host and select the domains it can sync.",
	"创建第一台客户机": "Create your first client",
	"域名":       "Domain",
	"每张证书同时覆盖此域名及其一级通配符。": "Each certificate covers this domain and its first-level wildcard.",
	"ACME 联系邮箱":  "ACME contact email",
	"选择已保存的凭据":   "Select a saved credential",
	"可管理的域名":     "Manageable domains",
	"选择凭据后显示域名。": "Select a credential to see its domains.",
	"自动签发并提前续签":  "Issue and renew automatically",
	"保存域名":       "Save domain",
	"取消":         "Cancel",
	"需要先保存该域名所属服务商的 DNS 凭据。": "Add a DNS credential for this domain's provider first.",
	"删除域名及其已发布证书，并移除相关授权？":   "Delete this domain, its published certificate, and all related grants?",
	"删除域名":      "Delete domain",
	"管理 DNS 凭据": "Manage DNS credential",
	"添加 DNS 凭据": "Add DNS credential",
	"例如，生产域名":   "e.g. production domains",
	"DNS 服务商":   "DNS provider",
	"保留密钥字段为空可仅更新凭据名称。":                      "Leave the secret fields blank to keep the saved credentials.",
	"Token 需具有目标域的 Zone Read 和 DNS Edit 权限。": "The token requires Zone Read and DNS Edit permissions for the target zone.",
	"保存凭据":         "Save credential",
	"删除这份 DNS 凭据？": "Delete this DNS credential?",
	"删除凭据":         "Delete credential",
	"密钥有效期":        "Key lifetime",
	"3 个月":         "3 months",
	"6 个月":         "6 months",
	"9 个月":         "9 months",
	"12 个月":        "12 months",
	"管理客户机":        "Manage client",
	"客户机名称":        "Client name",
	"例如，web-01":    "e.g. web-01",
	"允许拉取的证书":      "Allowed certificates",
	"暂无域名。可先创建客户机，添加域名后再授权。": "No domains yet. You can create the client and grant access after adding domains.",
	"保存授权":                                    "Save access",
	"创建并生成密钥":                                 "Create and generate key",
	"客户机密钥":                                   "Client key",
	"重发后旧密钥立即失效，继续？":                          "Issue a new key and invalidate the old one immediately?",
	"重发密钥":                                    "Rotate key",
	"立即吊销该客户机的密钥？":                            "Revoke this client's key immediately?",
	"吊销密钥":                                    "Revoke key",
	"删除这台客户机及其全部授权？":                          "Delete this client and all its grants?",
	"删除客户机":                                   "Delete client",
	"设置已保存":                                   "Settings saved",
	"记录已删除":                                   "Record deleted",
	"签发任务已进入队列":                               "Issuance job queued",
	"客户机密钥已吊销":                                "Client key revoked",
	"已签发新的客户机密钥":                              "New client key issued",
	"操作未完成，请重试并检查服务状态。":                       "The action failed. Retry and check the service status.",
	"找不到该记录，请刷新列表。":                           "Record not found. Refresh the list.",
	"记录编号无效。":                                 "Invalid record ID.",
	"名称必须为 1 至 100 个字符。":                      "Names must contain 1 to 100 characters.",
	"名称或域名已存在，请检查列表。":                         "The name or domain already exists.",
	"关联记录无效或正在使用，请刷新后重试。":                     "A related record is invalid or in use. Refresh and try again.",
	"未知凭据操作。":                                 "Unknown credential action.",
	"请选择支持的 DNS 服务商。":                         "Select a supported DNS provider.",
	"凭据的服务商无法更改，请新建凭据。":                       "Create a new credential to use a different provider.",
	"请填写 Cloudflare API Token。":               "Enter a Cloudflare API token.",
	"请同时填写 AccessKey ID 和 AccessKey Secret。":  "Enter both the AccessKey ID and AccessKey Secret.",
	"请同时填写腾讯云 SecretId 和 SecretKey。":          "Enter both the Tencent Cloud SecretId and SecretKey.",
	"缺少腾讯云 SecretId 或 SecretKey":              "Tencent Cloud SecretId or SecretKey is missing",
	"腾讯云 DNSPod 创建 TXT 记录失败，请检查域名和 CAM 权限":    "Tencent Cloud DNSPod could not create the TXT record. Check the domain and CAM permissions.",
	"腾讯云 DNSPod 返回无效记录 ID":                    "Tencent Cloud DNSPod returned an invalid record ID",
	"请先为该域名配置 ACME 联系邮箱。":                     "Set an ACME contact email for this domain first.",
	"该域名正在签发，请等待任务完成后再删除。":                    "Wait for the issuance job to finish before deleting this domain.",
	"未知域名操作。":                                 "Unknown domain action.",
	"请选择 DNS 凭据。":                             "Select a DNS credential.",
	"请输入有效域名，例如 example.com 或 *.example.com。": "Enter a valid domain such as example.com or *.example.com.",
	"请输入有效的 ACME 联系邮箱。":                       "Enter a valid ACME contact email.",
	"未知客户机操作。":                                "Unknown client action.",
	"请选择有效期限。":                                "Select a key lifetime.",
	"请选择 3、6、9 或 12 个月。":                      "Select 3, 6, 9, or 12 months.",
	"授权的域名无效。":                                "Invalid domain grant.",
	"不支持此请求方式":                                "Method not allowed",
	"表单无效或过大":                                 "Invalid or oversized form",
	"跨站请求被拒绝":                                 "Cross-site request denied",
	"请重新登录":                                   "Sign in again",
	"表单校验失败，请刷新后重试":                           "Form validation failed. Refresh and try again.",
	"无法创建登录表单":                                "Could not create the sign-in form",
	"登录表单已失效，请刷新后重试":                          "The sign-in form has expired. Refresh and try again.",
	"登录尝试过多，请在十分钟后重试。":                        "Too many sign-in attempts. Try again in ten minutes.",
	"管理密钥不正确。":                                "Incorrect admin key.",
	"无法创建会话":                                  "Could not create a session",
	"管理页面渲染失败":                                "Could not render the admin page",
	"签发成功":                                    "Certificate issued",
	"%s 重试":                                   "Retry at %s",
	"签发结果的证书、域名、证书链或私钥校验失败":                   "Validation failed for the issued certificate, domain, chain, or private key",
	"DNS 验证记录传播超时，请检查权威 DNS":                  "DNS validation timed out. Check authoritative DNS.",
	"写入 DNS 验证记录失败，请检查凭据权限与域名绑定":              "Could not create the DNS validation record. Check credential permissions and domain binding.",
	"证书机构签发限额已触发":                             "The certificate authority rate limit was reached",
	"域名 CAA 记录不允许签发":                          "The domain's CAA record blocks issuance",
	"ACME 订单验证或签发失败，请检查域名解析及 CA 可用性":          "ACME order validation or issuance failed. Check DNS and CA availability.",
	"清理上次 DNS 验证记录失败，请检查 DNS 权限":              "Could not clean up the previous DNS validation record. Check DNS permissions.",
	"DNS 凭据无效，请重新配置":                          "Invalid DNS credential. Update its configuration.",
	"ACME 账户注册或连接失败，请检查 CA 地址和联系邮箱":           "ACME registration or connection failed. Check the CA URL and contact email.",
	"DNS-01 配置无效":                             "Invalid DNS-01 configuration",
	"无法读取之前的证书":                               "Could not read the previous certificate",
	"DNS 验证记录清理失败，请检查 DNS 权限":                 "Could not clean up the DNS validation record. Check DNS permissions.",
	"证书机构返回无效 PEM":                            "The certificate authority returned invalid PEM",
	"证书机构返回无效证书":                              "The certificate authority returned an invalid certificate",
	"语言":                                      "Language",
	"外观":                                      "Appearance",
	"跟随系统":                                    "System",
	"浅色":                                      "Light",
	"深色":                                      "Dark",
	"安装客户端":                                   "Install client",
	"在 x86_64 或 ARM64 Linux 客户机上使用 root 执行以下命令。可用 sudo -i 进入 root shell。": "Run these commands as root on an x86_64 or ARM64 Linux client. Use sudo -i to open a root shell.",
	"安装依赖": "Install dependencies",
	"CentOS Linux 7 已停止维护。此命令需要可用的软件源。": "CentOS Linux 7 has reached end of life. This command requires a working package repository.",
	"通过 HTTPS 安装": "Install over HTTPS",
	"编辑 YAML，按域名设置证书路径和同步后的命令。将客户机密钥写入 token 文件。": "Edit the YAML to configure certificate paths and a post-sync command. Save the client key in the token file.",
	"若升级时保留了现有 JSON 配置，请编辑 config.json。":          "If you kept your existing JSON configuration during an upgrade, edit config.json.",
	"下载 YAML 示例":                       "Download YAML example",
	"首次同步":                             "First sync",
	"启用定时同步和每日心跳":                      "Schedule synchronization and daily heartbeats",
	"首次同步成功后，启用定时任务。":                  "Enable the schedule after the first sync succeeds.",
	"Linux 发行版":                        "Linux distribution",
	"Rocky Linux 和 AlmaLinux 也使用这组命令。": "Use these commands for Rocky Linux and AlmaLinux as well.",
	"使用 cron 时，运行 crontab -e，为 root 添加以下任务。同步后脚本若调用 nginx 或 kubectl，请使用绝对路径或在脚本中设置 PATH。": "For cron, run crontab -e and add the jobs below to root's crontab. If your post-sync script calls nginx or kubectl, use absolute paths or set PATH in the script.",
	"审计记录":    "Audit log",
	"查看页面":    "View page",
	"登录":      "Sign in",
	"手工签发":    "Request issuance",
	"提交证书吊销":  "Request certificate revocation",
	"下载 ZIP":  "Download ZIP",
	"保存客户机":   "Save client",
	"吊销客户机密钥": "Revoke client key",
	"拉取证书":    "Download certificate",
	"处理证书吊销":  "Process certificate revocation",
	"证书吊销已提交": "Certificate revocation requested",
	"证书已吊销":   "Certificate revoked",
	"吊销中":     "Revocation pending",
	"等待重试":    "Next retry",
	"该域名正在签发，请等待任务完成。":    "Certificate issuance is in progress. Wait for it to finish.",
	"证书正在吊销，请等待证书机构确认。":   "Waiting for the certificate authority to confirm revocation.",
	"证书不可吊销或版本已变更，请刷新页面。": "The certificate cannot be revoked or its version has changed. Refresh the page.",
	"证书不可下载或版本已变更，请刷新页面。": "The certificate is unavailable or its version has changed. Refresh the page.",
	"吊销证书": "Revoke certificate",
	"向证书机构提交吊销？提交后将停止分发当前版本并关闭自动续签。": "Request revocation from the certificate authority? This stops distribution of the current version and disables automatic renewal.",
	"筛选记录":        "Filter events",
	"全部":          "All",
	"管理操作":        "Admin actions",
	"客户端下载":       "Client downloads",
	"系统":          "System",
	"时间（UTC+8）":   "Time (UTC+8)",
	"操作者":         "Actor",
	"对象":          "Target",
	"来源 IP":       "Source IP",
	"查询 IP 归属":    "Look up IP details",
	"查询":          "Look up",
	"查询中…":        "Looking up…",
	"收起":          "Collapse",
	"国家":          "Country",
	"城市":          "City",
	"ASN 组织":      "ASN organization",
	"非公网 IP":      "Non-public IP",
	"查询失败，请重试。":   "Lookup failed. Try again.",
	"结果":          "Result",
	"成功":          "Success",
	"失败":          "Failed",
	"暂无审计记录":      "No audit events",
	"审计分页":        "Audit log pages",
	"最新记录":        "Latest events",
	"更早记录":        "Older events",
	"最后心跳（UTC+8）": "Last heartbeat (UTC+8)",
	"尚未收到心跳":      "No heartbeat received",
	"超过 48 小时未连接": "Offline for over 48 hours",
	"安全事件":        "Security events",
	"刷新最新记录":      "Refresh latest events",
	"最后一次请求 IP":   "Last request IP",
	"查看":          "View",
	"客户机详情":       "Client details",
	"证书拉取":        "Certificate downloads",
	"心跳明细":        "Heartbeats",
	"证书版本":        "Certificate version",
	"暂无心跳记录":      "No heartbeats yet",
	"暂无证书拉取记录":    "No certificate downloads yet",
	"详情分页":        "Client detail pages",
	"IP 已更新，请刷新页面后重试。": "The IP has changed. Refresh the page to try again.",
	"访客":       "Visitor",
	"请求返回 404": "Request returned 404",

	"服务商域名数":       "Provider domains",
	"%s 的服务商域名":    "Provider domains for %s",
	"该凭据下暂无服务商域名。": "No domains under this credential.",
	"无法查询域名列表":     "Unable to list domains",
	"名称服务器":        "Name servers",
	"注册商":          "Registrar",
	"关闭":           "Close",
	"正在查询注册信息…":    "Looking up registration details…",
	"部分注册信息查询失败。重新打开可重试。": "Some registration details could not be loaded. Reopen to try again.",
	"注册局数据": "Registry data",
	"注册局与注册商显示的到期时间可能不同。":                              "The registry and registrar may show different expiry dates.",
	"请检查 Token 的 Zone Read 权限和授权范围，再刷新重试。":             "Check the token's Zone Read permission and zone scope, then refresh and try again.",
	"请检查 AccessKey 的 alidns:DescribeDomains 权限，再刷新重试。": "Check the AccessKey's alidns:DescribeDomains permission, then refresh and try again.",
	"请检查腾讯云密钥的 dnspod:DescribeDomainList 权限，再刷新重试。":    "Check the Tencent Cloud key's dnspod:DescribeDomainList permission, then refresh and try again.",

	"无法加载页面，请重试。":     "Could not load the page. Please try again.",
	"无法确认操作结果，请查看列表。": "Could not confirm the result. Check the list.",
}
