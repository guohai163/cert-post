package admin

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"certpanel/internal/store"
)

// formError text is safe to show. Database, crypto and provider errors never reach the browser.
type formError string

func (e formError) Error() string { return string(e) }

type view struct {
	CSRF, Title, Section, Error, Token, TokenOwner, Notice string
	Lang, ChineseURL, EnglishURL, InstallOrigin            string
	ProgramVersion                                         string
	Editing, Creating, Setup                               bool
	InstallGuide                                           installGuide
	InstallTabs                                            []installGuide
	Credentials                                            []credential
	Domains                                                []domain
	Clients                                                []client
	Credential                                             credential
	Domain                                                 domain
	Client                                                 client
	ClientActivity                                         *clientActivity
	Selected                                               map[int64]bool
	AuditEvents                                            []store.AuditEvent
	AuditSource, AuditNext                                 string
	AuditOlder                                             bool
	Valid, Pending                                         int
}

type credential struct {
	ID             int64
	Name, Provider string
	Uses           int
}
type domain struct {
	ID, CredentialID, NotAfter, RenewAt, RunAt          int64
	Name, Credential, Job, Last, Status, Email, Version string
	Revoking, Downloadable                              bool
	RevokeAttempts                                      int
	RevokeRetry                                         int64
	Auto                                                bool
}
type client struct {
	ID, Expires, LastHeartbeat int64
	Name, DomainList, Status   string
	LastRequestIP              string
	Revoked, HeartbeatOverdue  bool
}

type installGuide struct {
	ID, Label, Dependencies, Note, Schedule string
	Cron                                    bool
}

const systemdSchedule = `systemctl enable --now cert-client.timer cert-client-heartbeat.timer
systemctl list-timers cert-client.timer cert-client-heartbeat.timer`

var installGuides = []installGuide{
	{
		ID: "debian", Label: "Ubuntu / Debian",
		Dependencies: "apt-get update && apt-get install -y curl ca-certificates",
		Schedule:     systemdSchedule,
	},
	{
		ID: "el", Label: "CentOS Stream / RHEL",
		Dependencies: "dnf install -y ca-certificates /usr/bin/curl",
		Note:         "Rocky Linux 和 AlmaLinux 也使用这组命令。",
		Schedule:     systemdSchedule,
	},
	{
		ID: "centos7", Label: "CentOS Linux 7",
		Dependencies: "yum install -y curl ca-certificates",
		Note:         "CentOS Linux 7 已停止维护。此命令需要可用的软件源。",
		Schedule: `yum install -y cronie
systemctl enable crond
systemctl start crond`,
		Cron: true,
	},
	{
		ID: "alpine", Label: "Alpine Linux",
		Dependencies: "apk add --no-cache curl ca-certificates",
		Schedule: `rc-update add crond default
rc-service crond start`,
		Cron: true,
	},
}

func idParam(values url.Values, key string) (int64, error) {
	id, err := strconv.ParseInt(values.Get(key), 10, 64)
	if err != nil || id <= 0 {
		return 0, formError("记录编号无效。")
	}
	return id, nil
}

func label(v string) (string, error) {
	v = strings.TrimSpace(v)
	if len(v) == 0 || utf8.RuneCountInString(v) > 100 || strings.ContainsAny(v, "\r\n\x00") {
		return "", formError("名称必须为 1 至 100 个字符。")
	}
	return v, nil
}

var installHost = regexp.MustCompile(`^([a-zA-Z0-9.-]+|\[[0-9A-Fa-f:.]+\])(:[0-9]+)?$`)

func (s *server) page(w http.ResponseWriter, r *http.Request, csrf string) {
	section := strings.TrimPrefix(r.URL.Path, "/")
	if section == "audit" {
		s.auditPage(w, r, csrf)
		return
	}
	titles := map[string]string{"domains": "域名与证书", "credentials": "DNS 凭据", "clients": "客户机"}
	title, ok := titles[section]
	if !ok {
		http.NotFound(w, r)
		return
	}
	v := view{CSRF: csrf, Title: title, Section: section, Selected: map[int64]bool{}}
	query := r.URL.Query()
	if section == "clients" && query.Has("view") {
		s.clientActivityPage(w, r, v)
		return
	}
	if section == "clients" && query.Get("setup") == "1" {
		v.Setup = true
		v.Title = "安装客户端"
		v.InstallTabs = installGuides
		v.InstallGuide = installGuides[0]
		for _, guide := range installGuides {
			if guide.ID == query.Get("distro") {
				v.InstallGuide = guide
				break
			}
		}
		v.InstallOrigin = "https://certs.example.com"
		if installHost.MatchString(r.Host) {
			v.InstallOrigin = "https://" + r.Host
		}
		s.note(r, store.AuditEvent{Source: "admin", Action: "view", Target: "client-setup", IP: s.ip(r), Result: "success"})
		s.render(w, r, 200, "panel", v)
		return
	}
	v.Creating = query.Get("new") == "1"
	var editID int64
	if query.Has("edit") {
		var err error
		editID, err = idParam(query, "edit")
		if err != nil {
			http.NotFound(w, r)
			return
		}
	}
	err := s.loadPage(r.Context(), &v, editID)
	if err != nil {
		s.report(w, r, section, csrf, err)
		return
	}
	if editID > 0 && !v.Editing {
		http.NotFound(w, r)
		return
	}
	if handle := query.Get("receipt"); section == "clients" && handle != "" {
		c, _ := r.Cookie(sessionCookie)
		s.mu.Lock()
		current := s.sessions[c.Value]
		receipt := current.receipts[handle]
		delete(current.receipts, handle)
		s.mu.Unlock()
		if receipt.expires.After(time.Now()) {
			v.Token = receipt.token
			v.TokenOwner = receipt.client
		}
	}
	switch query.Get("done") {
	case "save":
		v.Notice = "设置已保存"
	case "delete":
		v.Notice = "记录已删除"
	case "issue":
		v.Notice = "签发任务已进入队列"
	case "revoke":
		v.Notice = "客户机密钥已吊销"
	case "revoke-cert":
		v.Notice = "证书吊销已提交"
	case "reset":
		v.Notice = "已签发新的客户机密钥"
	}
	target := section
	if v.Editing {
		switch section {
		case "domains":
			target = v.Domain.Name
		case "clients":
			target = v.Client.Name
		case "credentials":
			target = v.Credential.Name
		}
	}
	s.note(r, store.AuditEvent{Source: "admin", Action: "view", Target: target, IP: s.ip(r), Result: "success"})
	s.render(w, r, 200, "panel", v)
}

func (s *server) loadPage(ctx context.Context, v *view, editID int64) error {
	if v.Section == "credentials" || v.Section == "domains" {
		rows, err := s.store.DB.QueryContext(ctx, `SELECT c.id,c.name,c.provider,COUNT(d.id) FROM credentials c LEFT JOIN domains d ON d.credential_id=c.id GROUP BY c.id ORDER BY c.name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var x credential
			if err := rows.Scan(&x.ID, &x.Name, &x.Provider, &x.Uses); err != nil {
				return err
			}
			v.Credentials = append(v.Credentials, x)
			if v.Section == "credentials" && editID == x.ID {
				v.Credential = x
				v.Editing = true
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
	}
	if v.Section == "domains" || v.Section == "clients" {
		rows, err := s.store.DB.QueryContext(ctx, `SELECT d.id,d.name,d.credential_id,c.name,d.auto,d.not_after,d.renew_at,d.last_result,COALESCE(j.state,''),COALESCE(j.run_at,0),d.acme_email,d.version,d.bundle IS NOT NULL,COALESCE(r.confirmed_at,0),COALESCE(r.attempts,0),COALESCE(r.retry_at,0),r.domain_id IS NOT NULL FROM domains d JOIN credentials c ON c.id=d.credential_id LEFT JOIN jobs j ON j.domain_id=d.id LEFT JOIN certificate_revocations r ON r.domain_id=d.id AND r.version=d.version ORDER BY d.name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var x domain
			var hasBundle, hasRevocation bool
			var confirmed int64
			if err := rows.Scan(&x.ID, &x.Name, &x.CredentialID, &x.Credential, &x.Auto, &x.NotAfter, &x.RenewAt, &x.Last, &x.Job, &x.RunAt, &x.Email, &x.Version, &hasBundle, &confirmed, &x.RevokeAttempts, &x.RevokeRetry, &hasRevocation); err != nil {
				return err
			}
			x.Revoking = hasRevocation && confirmed == 0
			x.Downloadable = !hasRevocation && hasBundle && x.NotAfter > time.Now().Unix()
			switch {
			case x.Revoking:
				x.Status = "吊销中"
			case hasRevocation:
				x.Status = "已吊销"
			case x.NotAfter == 0:
				x.Status = "待签发"
			case x.NotAfter <= time.Now().Unix():
				x.Status = "已过期"
			default:
				x.Status = "有效"
				v.Valid++
			}
			if x.Job != "" {
				v.Pending++
			}
			v.Domains = append(v.Domains, x)
			if v.Section == "domains" && x.ID == editID {
				v.Domain = x
				v.Editing = true
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
	}
	if v.Section == "clients" {
		now := time.Now()
		cutoff := now.Add(-48 * time.Hour).Unix()
		rows, err := s.store.DB.QueryContext(ctx, `SELECT c.id,c.name,c.expires_at,c.revoked,
			COALESCE(group_concat(d.name,', '),''),h.last_seen_at,c.last_request_ip,
			COALESCE(NULLIF(h.last_seen_at,0),h.monitored_since)<?
			FROM clients c JOIN client_heartbeats h ON h.client_id=c.id
			LEFT JOIN grants g ON g.client_id=c.id LEFT JOIN domains d ON d.id=g.domain_id
			GROUP BY c.id ORDER BY c.name`, cutoff)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var x client
			if err := rows.Scan(&x.ID, &x.Name, &x.Expires, &x.Revoked, &x.DomainList, &x.LastHeartbeat, &x.LastRequestIP, &x.HeartbeatOverdue); err != nil {
				return err
			}
			switch {
			case x.Revoked:
				x.Status = "已吊销"
			case x.Expires <= now.Unix():
				x.Status = "已过期"
			default:
				x.Status = "有效"
			}
			v.Clients = append(v.Clients, x)
			if x.ID == editID {
				v.Client = x
				v.Editing = true
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if v.Editing {
			g, err := s.store.DB.QueryContext(ctx, "SELECT domain_id FROM grants WHERE client_id=?", editID)
			if err != nil {
				return err
			}
			defer g.Close()
			for g.Next() {
				var id int64
				if err := g.Scan(&id); err != nil {
					return err
				}
				v.Selected[id] = true
			}
			return g.Err()
		}
	}
	return nil
}

func (s *server) report(w http.ResponseWriter, r *http.Request, section, csrf string, err error) {
	code := 500
	msg := "操作未完成，请重试并检查服务状态。"
	var expected formError
	if errors.As(err, &expected) {
		code = 400
		msg = string(expected)
	}
	if errors.Is(err, sql.ErrNoRows) {
		code = 404
		msg = "找不到该记录，请刷新列表。"
	}
	s.render(w, r, code, "error", view{Title: "操作未完成", Section: section, CSRF: csrf, Error: msg})
}

func (s *server) mutate(w http.ResponseWriter, r *http.Request, csrf string) {
	section, action, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if !panelAction(section, action) {
		http.NotFound(w, r)
		return
	}
	if section == "domains" && action == "download" {
		s.downloadZIP(w, r, csrf)
		return
	}
	event := s.adminEvent(r, section+"."+action)
	defer func() {
		if event.Result != "success" {
			s.note(r, event)
		}
	}()
	tx, err := s.store.DB.BeginTx(r.Context(), nil)
	if err != nil {
		s.report(w, r, section, csrf, err)
		return
	}
	defer tx.Rollback()
	f := r.PostForm
	var id int64
	if action != "save" || f.Get("id") != "" {
		id, err = idParam(f, "id")
		if err != nil {
			s.report(w, r, section, csrf, err)
			return
		}
	}
	if id != 0 {
		err = tx.QueryRow("SELECT name FROM "+section+" WHERE id=?", id).Scan(&event.Target)
		if err != nil {
			s.report(w, r, section, csrf, err)
			return
		}
	}
	var token string
	switch section {
	case "credentials":
		err = s.changeCredential(tx, action, id, f)
	case "domains":
		if action == "revoke" {
			err = queueRevocation(tx, id, f, &event)
		} else {
			err = changeDomain(tx, action, id, f)
		}
	case "clients":
		token, err = changeClient(tx, action, id, f)
	}
	var receipt keyReceipt
	var handle string
	if err == nil && token != "" {
		receipt = keyReceipt{token: token, client: f.Get("name"), expires: time.Now().Add(5 * time.Minute)}
		if action == "reset" {
			err = tx.QueryRow("SELECT name FROM clients WHERE id=?", id).Scan(&receipt.client)
		}
		if err == nil {
			handle, err = store.NewToken()
		}
	}
	if err == nil {
		if action == "save" && (section != "domains" || id == 0) {
			event.Target = strings.TrimSpace(f.Get("name"))
			if section == "domains" {
				event.Target, _ = store.NormalizeDomain(event.Target)
			}
		}
		success := event
		success.Result = "success"
		err = store.RecordAudit(r.Context(), tx, success)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		s.report(w, r, section, csrf, err)
		return
	}
	event.Result = "success"
	if section == "domains" && action == "revoke" {
		action = "revoke-cert"
	}
	target := "/" + section + "?done=" + action
	if handle != "" {
		c, _ := r.Cookie(sessionCookie)
		s.mu.Lock()
		if current, ok := s.sessions[c.Value]; ok {
			if current.receipts == nil {
				current.receipts = map[string]keyReceipt{}
			}
			for id, pending := range current.receipts {
				if !pending.expires.After(time.Now()) {
					delete(current.receipts, id)
				}
			}
			current.receipts[handle] = receipt
			s.sessions[c.Value] = current
		}
		s.mu.Unlock()
		target += "&receipt=" + handle
	}
	http.Redirect(w, r, target, 303)
}

func panelAction(section, action string) bool {
	if section != "domains" && section != "credentials" && section != "clients" {
		return false
	}
	_, ok := auditActions[section+"."+action]
	return ok
}

func affected(result sql.Result, err error) error {
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint") {
			return formError("名称或域名已存在，请检查列表。")
		}
		if strings.Contains(err.Error(), "FOREIGN KEY constraint") {
			return formError("关联记录无效或正在使用，请刷新后重试。")
		}
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n == 0 {
		return sql.ErrNoRows
	}
	return err
}

func (s *server) changeCredential(tx *sql.Tx, action string, id int64, f url.Values) error {
	switch action {
	case "delete":
		var names string
		if err := tx.QueryRow("SELECT COALESCE(group_concat(name, '、'),'') FROM domains WHERE credential_id=?", id).Scan(&names); err != nil {
			return err
		}
		if names != "" {
			return formError("请先为以下域名更换凭据：" + names)
		}
		return affected(tx.Exec("DELETE FROM credentials WHERE id=?", id))
	case "save":
	default:
		return formError("未知凭据操作。")
	}
	name, err := label(f.Get("name"))
	if err != nil {
		return err
	}
	provider := f.Get("provider")
	secret := store.DNSSecret{}
	switch provider {
	case "cloudflare":
		secret.Token = strings.TrimSpace(f.Get("token"))
	case "alidns":
		secret.AccessKeyID = strings.TrimSpace(f.Get("access_key_id"))
		secret.AccessKeySecret = strings.TrimSpace(f.Get("access_key_secret"))
	case "dnspod":
		secret.SecretID = strings.TrimSpace(f.Get("secret_id"))
		secret.SecretKey = strings.TrimSpace(f.Get("secret_key"))
	default:
		return formError("请选择支持的 DNS 服务商。")
	}
	if id != 0 {
		var old string
		if err := tx.QueryRow("SELECT provider FROM credentials WHERE id=?", id).Scan(&old); err != nil {
			return err
		}
		if old != provider {
			return formError("凭据的服务商无法更改，请新建凭据。")
		}
		if secret == (store.DNSSecret{}) {
			return affected(tx.Exec("UPDATE credentials SET name=? WHERE id=?", name, id))
		}
	}
	if provider == "cloudflare" && secret.Token == "" {
		return formError("请填写 Cloudflare API Token。")
	}
	if provider == "alidns" && (secret.AccessKeyID == "" || secret.AccessKeySecret == "") {
		return formError("请同时填写 AccessKey ID 和 AccessKey Secret。")
	}
	if provider == "dnspod" && (secret.SecretID == "" || secret.SecretKey == "") {
		return formError("请同时填写腾讯云 SecretId 和 SecretKey。")
	}
	raw, err := json.Marshal(secret)
	if err != nil {
		return err
	}
	sealed, err := s.store.Seal(raw)
	if err != nil {
		return err
	}
	if id != 0 {
		return affected(tx.Exec("UPDATE credentials SET name=?,secret=? WHERE id=?", name, sealed, id))
	}
	return affected(tx.Exec("INSERT INTO credentials(name,provider,secret) VALUES(?,?,?)", name, provider, sealed))
}

func changeDomain(tx *sql.Tx, action string, id int64, f url.Values) error {
	if id != 0 {
		var pending bool
		if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM certificate_revocations WHERE domain_id=? AND confirmed_at=0)", id).Scan(&pending); err != nil {
			return err
		}
		if pending {
			return formError("证书正在吊销，请等待证书机构确认。")
		}
	}
	switch action {
	case "issue":
		var email string
		if err := tx.QueryRow("SELECT acme_email FROM domains WHERE id=?", id).Scan(&email); err != nil {
			return err
		}
		if email == "" {
			return formError("请先为该域名配置 ACME 联系邮箱。")
		}
		_, err := tx.Exec(`INSERT INTO jobs(domain_id,run_at,manual) VALUES(?,?,1) ON CONFLICT(domain_id) DO UPDATE SET manual=1, run_at=CASE WHEN state='queued' THEN excluded.run_at ELSE run_at END`, id, time.Now().Unix())
		return err
	case "delete":
		var running bool
		if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM jobs WHERE domain_id=? AND state='running')", id).Scan(&running); err != nil {
			return err
		}
		if running {
			return formError("该域名正在签发，请等待任务完成后再删除。")
		}
		return affected(tx.Exec("DELETE FROM domains WHERE id=?", id))
	case "save":
	default:
		return formError("未知域名操作。")
	}
	cred, err := idParam(f, "credential_id")
	if err != nil {
		return formError("请选择 DNS 凭据。")
	}
	email, err := store.NormalizeACMEEmail(f.Get("acme_email"))
	if err != nil {
		return formError(err.Error())
	}
	auto := f.Get("auto") == "on"
	if id == 0 {
		name, err := store.NormalizeDomain(f.Get("name"))
		if err != nil {
			return formError("请输入有效域名，例如 example.com 或 *.example.com。")
		}
		res, err := tx.Exec("INSERT INTO domains(name,credential_id,auto,acme_email) VALUES(?,?,?,?)", name, cred, auto, email)
		if err = affected(res, err); err != nil {
			return err
		}
		id, err = res.LastInsertId()
		if err != nil {
			return err
		}
	} else {
		if err := affected(tx.Exec("UPDATE domains SET credential_id=?,auto=?,acme_email=? WHERE id=?", cred, auto, email, id)); err != nil {
			return err
		}
	}
	if !auto {
		_, err = tx.Exec("DELETE FROM jobs WHERE domain_id=? AND state='queued' AND manual=0", id)
		return err
	}
	_, err = tx.Exec(`INSERT INTO jobs(domain_id,run_at) SELECT id,? FROM domains WHERE id=? AND (version='' OR renew_at<=?) ON CONFLICT(domain_id) DO NOTHING`, time.Now().Unix(), id, time.Now().Unix())
	return err
}

func changeClient(tx *sql.Tx, action string, id int64, f url.Values) (string, error) {
	switch action {
	case "revoke":
		return "", affected(tx.Exec("UPDATE clients SET revoked=1 WHERE id=?", id))
	case "delete":
		return "", affected(tx.Exec("DELETE FROM clients WHERE id=?", id))
	case "save", "reset":
	default:
		return "", formError("未知客户机操作。")
	}
	var token string
	var expires time.Time
	if id == 0 || action == "reset" {
		months := 3
		var err error
		if v := f.Get("months"); v != "" {
			months, err = strconv.Atoi(v)
			if err != nil {
				return "", formError("请选择有效期限。")
			}
		}
		expires, err = store.Expiry(time.Now().In(panelTimeZone), months)
		if err != nil {
			return "", formError("请选择 3、6、9 或 12 个月。")
		}
		token, err = store.NewToken()
		if err != nil {
			return "", err
		}
	}
	if action == "reset" {
		return token, affected(tx.Exec("UPDATE clients SET token_hash=?,expires_at=?,revoked=0 WHERE id=?", store.TokenHash(token), expires.Unix(), id))
	}
	name, err := label(f.Get("name"))
	if err != nil {
		return "", err
	}
	if id == 0 {
		res, err := tx.Exec("INSERT INTO clients(name,token_hash,expires_at) VALUES(?,?,?)", name, store.TokenHash(token), expires.Unix())
		if err = affected(res, err); err != nil {
			return "", err
		}
		id, err = res.LastInsertId()
		if err != nil {
			return "", err
		}
	} else {
		if err := affected(tx.Exec("UPDATE clients SET name=? WHERE id=?", name, id)); err != nil {
			return "", err
		}
		if _, err := tx.Exec("DELETE FROM grants WHERE client_id=?", id); err != nil {
			return "", err
		}
	}
	for _, raw := range f["domain_id"] {
		d, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || d <= 0 {
			return "", formError("授权的域名无效。")
		}
		if err := affected(tx.Exec("INSERT INTO grants(client_id,domain_id) VALUES(?,?)", id, d)); err != nil {
			return "", err
		}
	}
	return token, nil
}
