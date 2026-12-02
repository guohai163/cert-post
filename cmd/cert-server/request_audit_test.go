package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"certpanel/internal/admin"
	"certpanel/internal/store"
)

func TestSecurityAuditIncludesLoginAndNotFound(t *testing.T) {
	t.Setenv("TRUSTED_PROXY_CIDRS", "10.0.0.2/32,172.70.123.85/32")
	s, err := store.New(filepath.Join(t.TempDir(), "audit.db"), bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer s.DB.Close()
	key := strings.Repeat("k", 64)
	ui, err := admin.New(s, key)
	if err != nil {
		t.Fatal(err)
	}
	handler := router(s, ui)
	cookies := make(map[string]*http.Cookie)
	request := func(method, path string, form url.Values, wantStatus int) string {
		t.Helper()
		req := httptest.NewRequest(method, "https://certs.example.test"+path, strings.NewReader(form.Encode()))
		req.RemoteAddr = "10.0.0.2:443"
		req.Header.Set("X-Forwarded-For", "198.51.100.1, 203.0.113.5, 172.70.123.85")
		if form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		for _, cookie := range cookies {
			req.AddCookie(cookie)
		}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)
		if recorder.Code != wantStatus {
			t.Fatalf("%s %s: HTTP %d, want %d", method, path, recorder.Code, wantStatus)
		}
		for _, cookie := range recorder.Result().Cookies() {
			if cookie.MaxAge < 0 {
				delete(cookies, cookie.Name)
			} else {
				cookies[cookie.Name] = cookie
			}
		}
		return recorder.Body.String()
	}
	request("GET", "/missing?secret=private-query", nil, 404)
	request("GET", "/api/v1/missing", nil, 404)
	request("POST", "/login", url.Values{"key": {"incorrect"}}, 403)
	csrf := formValue(t, request("GET", "/login", nil, 200), `name="csrf" value="([0-9a-f]{64})"`)
	request("POST", "/login", url.Values{"csrf": {csrf}, "key": {"incorrect"}}, 401)
	request("POST", "/login", url.Values{"csrf": {csrf}, "key": {key}}, 303)
	page := request("GET", "/audit?source=security&lang=en", nil, 200)
	if !strings.Contains(page, "Security events") || !strings.Contains(page, "Refresh latest events") ||
		!strings.Contains(page, "Request returned 404") || !strings.Contains(page, "Sign in") {
		t.Fatal("security filter is missing login or not-found events")
	}

	rows, err := s.DB.Query("SELECT action,target,ip,result FROM audit_events ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var events []string
	for rows.Next() {
		var action, target, ip, result string
		if err := rows.Scan(&action, &target, &ip, &result); err != nil {
			t.Fatal(err)
		}
		if ip != "203.0.113.5" {
			t.Fatalf("recorded source IP %q, want client IP", ip)
		}
		events = append(events, strings.Join([]string{action, target, result}, "|"))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if want := []string{
		"http.not_found|GET /missing|failed", "http.not_found|GET /api/v1/missing|failed",
		"login|HTTP 403|failed", "login|HTTP 401|failed", "login||success",
	}; !slices.Equal(events, want) {
		t.Fatalf("unexpected audit events: %v", events)
	}
}
