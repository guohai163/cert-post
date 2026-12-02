package admin

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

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
