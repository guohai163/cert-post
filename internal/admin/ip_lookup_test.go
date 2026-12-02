package admin

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"certpanel/internal/api"
	"certpanel/internal/store"
)

type lookupTransport func(*http.Request) (*http.Response, error)

func (f lookupTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAuditIPLookup(t *testing.T) {
	s, b := setup(t)
	record := func(ip string) string {
		t.Helper()
		if err := store.RecordAudit(t.Context(), s.DB, store.AuditEvent{
			Source: "admin", Action: "login", Result: "success", IP: ip,
		}); err != nil {
			t.Fatal(err)
		}
		var id int64
		if err := s.DB.QueryRow("SELECT max(id) FROM audit_events").Scan(&id); err != nil {
			t.Fatal(err)
		}
		return strconv.FormatInt(id, 10)
	}
	public := url.Values{"id": {record("1.1.1.1")}}
	private := url.Values{"id": {record("::ffff:100.64.0.1")}}
	ipv6 := url.Values{"id": {record("2606:4700:4700::1111")}}
	bad := url.Values{"id": {record("hostname.example")}}
	lookups := 0
	b.h.(*server).ipLookup.Transport = lookupTransport(func(req *http.Request) (*http.Response, error) {
		lookups++
		ip := req.URL.Query().Get("ip")
		if req.URL.Scheme != "https" || req.URL.Host != "ipconfig.io" || req.URL.Path != "/json" ||
			(ip != "1.1.1.1" && ip != "2606:4700:4700::1111") {
			t.Fatalf("unexpected provider request %s", req.URL)
		}
		if req.Header.Get("Cookie") != "" || req.Header.Get("Authorization") != "" {
			t.Fatal("sent credentials to the provider")
		}
		if ip == "2606:4700:4700::1111" {
			return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {"https://other.example/"}}, Body: io.NopCloser(strings.NewReader(""))}, nil
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(`{"country":"Australia","asn":13335,"asn_org":"Cloudflare","hostname":"ignored.example"}`)),
		}, nil
	})

	const path = "/audit/ip-lookup"
	b.request(http.MethodPost, path, public, http.StatusUnauthorized)
	b.authenticate()
	page := b.request(http.MethodGet, "/audit?lang=en", nil, http.StatusOK)
	if !strings.Contains(page, "Look up IP details 1.1.1.1") || lookups != 0 {
		t.Fatal("audit page must render the lookup button without contacting the provider")
	}
	b.request(http.MethodGet, path, nil, http.StatusMethodNotAllowed)
	b.request(http.MethodPost, path, public, http.StatusForbidden)
	b.post(path, url.Values{"id": {"999999999"}}, http.StatusNotFound)
	b.post(path, bad, http.StatusBadRequest)
	if got := b.post(path, private, http.StatusOK); !strings.Contains(got, `"local":true`) || lookups != 0 {
		t.Fatalf("non-public lookup returned %s and made %d outbound requests", got, lookups)
	}
	public.Set("ip", "8.8.8.8")
	body := b.post(path, public, http.StatusOK)
	var details auditIPDetails
	if err := json.Unmarshal([]byte(body), &details); err != nil || details.Country != "Australia" ||
		details.ASN != "AS13335" || details.ASNOrg != "Cloudflare" || details.Local || strings.Contains(body, "ignored.example") {
		t.Fatalf("unfiltered or incomplete provider result: %s", body)
	}
	b.post(path, ipv6, http.StatusBadGateway)
	if lookups != 2 {
		t.Fatalf("provider called %d times, want 2", lookups)
	}
}

func TestClientActivityAndLatestIP(t *testing.T) {
	t.Setenv("TRUSTED_PROXY_CIDRS", "192.0.2.0/24")
	s, b := setup(t)
	key := strings.Repeat("a", 64)
	otherKey := strings.Repeat("b", 64)
	if _, err := s.DB.Exec(`INSERT INTO clients(name,token_hash,expires_at)
		VALUES ('host-a',?,unixepoch()+3600),('host-b',?,unixepoch()+3600)`, store.TokenHash(key), store.TokenHash(otherKey)); err != nil {
		t.Fatal(err)
	}
	handler := api.New(s)
	request := func(method, path, token, ip string, code int) {
		t.Helper()
		r := httptest.NewRequest(method, path, nil)
		r.RemoteAddr = "192.0.2.1:12345"
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("X-Forwarded-For", ip)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != code {
			t.Fatalf("%s %s returned %d, want %d", method, path, w.Code, code)
		}
	}
	const heartbeat = "/api/v1/heartbeat"
	const certificates = "/api/v1/certificates"
	request(http.MethodPost, heartbeat, key, "1.0.0.1", http.StatusNoContent)
	request(http.MethodPost, heartbeat, key, "8.8.4.4", http.StatusNoContent)
	request(http.MethodPost, heartbeat, otherKey, "8.8.8.8", http.StatusNoContent)
	request(http.MethodGet, certificates+"/123/bundle", key, "9.9.9.9", http.StatusNotFound)
	request(http.MethodGet, certificates, key, "1.1.1.1", http.StatusOK)
	request(http.MethodPost, heartbeat, strings.Repeat("c", 64), "149.112.112.112", http.StatusUnauthorized)

	b.request(http.MethodGet, "/clients?view=1", nil, http.StatusSeeOther)
	b.authenticate()
	page := b.request(http.MethodGet, "/clients", nil, http.StatusOK)
	if !strings.Contains(page, `href="/clients?view=1">查看</a>`) || !strings.Contains(page, "查询 IP 归属 1.1.1.1") || strings.Contains(page, "查询 IP 归属 9.9.9.9") {
		t.Fatal("client list is missing the details link or the latest request IP")
	}
	page = b.request(http.MethodGet, "/clients?view=1", nil, http.StatusOK)
	if !strings.Contains(page, `aria-current="page">证书拉取</a>`) || !strings.Contains(page, "9.9.9.9") || !strings.Contains(page, "失败") || strings.Contains(page, "1.0.0.1") {
		t.Fatal("default tab did not render the certificate pull attempt")
	}
	page = b.request(http.MethodGet, "/clients?view=1&tab=heartbeat", nil, http.StatusOK)
	if !strings.Contains(page, `aria-current="page">心跳明细</a>`) || !strings.Contains(page, "1.0.0.1") || !strings.Contains(page, "8.8.4.4") || strings.Contains(page, "8.8.8.8") || strings.Contains(page, "149.112.112.112") {
		t.Fatal("heartbeat tab is missing requests or lists other clients")
	}
	if _, err := s.DB.Exec("UPDATE clients SET name='renamed' WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	page = b.request(http.MethodGet, "/clients?view=1", nil, http.StatusOK)
	if !strings.Contains(page, "<h1>renamed</h1>") || !strings.Contains(page, "9.9.9.9") {
		t.Fatal("renaming the client lost its certificate history")
	}

	const lookup = "/clients/ip-lookup"
	b.request(http.MethodGet, lookup, nil, http.StatusMethodNotAllowed)
	b.request(http.MethodPost, lookup, url.Values{"id": {"1"}, "ip": {"1.1.1.1"}}, http.StatusForbidden)
	b.h.(*server).ipLookup.Transport = lookupTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Query().Get("ip") != "1.1.1.1" {
			t.Fatalf("unexpected provider request %s", req.URL)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"country":"Australia","city":"Sydney"}`))}, nil
	})
	b.post(lookup, url.Values{"id": {"1"}, "ip": {"9.9.9.9"}}, http.StatusConflict)
	body := b.post(lookup, url.Values{"id": {"1"}, "ip": {"1.1.1.1"}}, http.StatusOK)
	if !strings.Contains(body, `"city":"Sydney"`) {
		t.Fatalf("unexpected client IP lookup response %s", body)
	}
}
