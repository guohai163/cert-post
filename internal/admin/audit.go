package admin

import (
	"log"
	"net/http"
	"strconv"

	"certpanel/internal/store"
)

var auditActions = map[string]string{
	"login": "登录", "logout": "退出", "view": "查看页面",
	"domains.save": "保存域名", "domains.delete": "删除域名", "domains.issue": "手工签发",
	"domains.revoke": "提交证书吊销", "domains.download": "下载 ZIP",
	"credentials.save": "保存凭据", "credentials.delete": "删除凭据",
	"clients.save": "保存客户机", "clients.delete": "删除客户机",
	"clients.reset": "重发密钥", "clients.revoke": "吊销客户机密钥",
	"certificates.download": "拉取证书", "certificates.revoke": "处理证书吊销",
	"http.not_found": "请求返回 404",
}

func (s *server) adminEvent(r *http.Request, action string) store.AuditEvent {
	return store.AuditEvent{Source: "admin", Action: action, IP: s.ip(r), Result: "failed"}
}

func (s *server) note(r *http.Request, event store.AuditEvent) {
	if err := store.RecordAudit(r.Context(), s.store.DB, event); err != nil && r.Context().Err() == nil {
		log.Print("无法写入管理审计记录")
	}
}

func (s *server) auditPage(w http.ResponseWriter, r *http.Request, csrf string) {
	v := view{Title: "审计记录", Section: "audit", CSRF: csrf}
	query := r.URL.Query()
	switch source := query.Get("source"); source {
	case "admin", "client", "system", "security":
		v.AuditSource = source
	}
	var before int64
	if query.Has("before") {
		var err error
		before, err = idParam(query, "before")
		if err != nil {
			http.NotFound(w, r)
			return
		}
	}

	const pageSize = 50
	stmt := "SELECT id,at,source,actor,action,target,version,ip,result FROM audit_events WHERE 1=1"
	var args []any
	if v.AuditSource == "security" {
		stmt += " AND (source='security' OR action='login')"
	} else if v.AuditSource != "" {
		stmt += " AND source=?"
		args = append(args, v.AuditSource)
	}
	if before > 0 {
		stmt += " AND id<?"
		args = append(args, before)
	}
	args = append(args, pageSize+1)
	rows, err := s.store.DB.QueryContext(r.Context(), stmt+" ORDER BY id DESC LIMIT ?", args...)
	if err != nil {
		s.report(w, r, v.Section, csrf, err)
		return
	}
	defer rows.Close()
	for rows.Next() {
		var e store.AuditEvent
		if err = rows.Scan(&e.ID, &e.At, &e.Source, &e.Actor, &e.Action, &e.Target, &e.Version, &e.IP, &e.Result); err != nil {
			s.report(w, r, v.Section, csrf, err)
			return
		}
		if len(v.AuditEvents) == pageSize {
			v.AuditNext = "/audit?before=" + strconv.FormatInt(v.AuditEvents[pageSize-1].ID, 10)
			if v.AuditSource != "" {
				v.AuditNext += "&source=" + v.AuditSource
			}
			break
		}
		v.AuditEvents = append(v.AuditEvents, e)
	}
	if err = rows.Err(); err != nil {
		s.report(w, r, v.Section, csrf, err)
		return
	}
	v.AuditOlder = before > 0
	s.render(w, r, 200, "panel", v)
}
