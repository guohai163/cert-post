package main

import (
	"context"
	"log"
	"net/http"
	"strconv"
	"time"

	"certpanel/internal/requestip"
	"certpanel/internal/store"
)

type auditResponse struct {
	http.ResponseWriter
	status int
}

func (w *auditResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *auditResponse) WriteHeader(status int) {
	if w.status == 0 && status >= 200 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *auditResponse) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(body)
}

func auditHTTP(s *store.Store, next http.Handler) http.Handler {
	proxies, _ := requestip.Configured()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		response := &auditResponse{ResponseWriter: w}
		next.ServeHTTP(response, r)
		event := store.AuditEvent{Result: "failed"}
		switch {
		case response.status == http.StatusNotFound:
			event.Source, event.Action = "security", "http.not_found"
			target := r.Method + " " + r.URL.EscapedPath()
			event.Target = target[:min(len(target), 512)]
		case r.Method == http.MethodPost && r.URL.Path == "/login" && response.status >= 400:
			event.Source, event.Action = "admin", "login"
			event.Target = "HTTP " + strconv.Itoa(response.status)
		default:
			return
		}
		event.IP = proxies.IP(r)
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 2*time.Second)
		defer cancel()
		if err := store.RecordAudit(ctx, s.DB, event); err != nil {
			log.Print("无法写入请求审计记录")
		}
	})
}
