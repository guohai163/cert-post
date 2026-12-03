package admin

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"certpanel/internal/store"
)

type browser struct {
	location string
	t        *testing.T
	h        http.Handler
	cookies  map[string]*http.Cookie
	csrf     string
}

var hiddenCSRF = regexp.MustCompile(`name="csrf" value="([a-f0-9]{64})"`)
var keyPattern = regexp.MustCompile(`<code id="issued-key">([a-f0-9]{64})</code>`)

func setup(t *testing.T) (*store.Store, *browser) {
	t.Helper()
	s, err := store.New(filepath.Join(t.TempDir(), "test.sqlite"), bytes.Repeat([]byte("M"), 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.DB.Close() })
	h, err := New(s, strings.Repeat("T", 64))
	if err != nil {
		t.Fatal(err)
	}
	return s, &browser{t: t, h: h, cookies: map[string]*http.Cookie{}}
}

func (b *browser) request(method, path string, form url.Values, status int) string {
	b.t.Helper()
	r := httptest.NewRequest(method, "https://panel.test"+path, strings.NewReader(form.Encode()))
	if method == "POST" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for _, c := range b.cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	b.h.ServeHTTP(w, r)
	b.location = w.Header().Get("Location")
	for _, c := range w.Result().Cookies() {
		if !c.HttpOnly || !c.Secure || c.Path != "/" || c.SameSite != http.SameSiteStrictMode {
			b.t.Fatal("insecure cookie")
		}
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c
		}
	}
	if w.Code != status {
		b.t.Fatalf("%s %s: got %d, expected %d: %s", method, path, w.Code, status, w.Body.String())
	}
	if v := hiddenCSRF.FindStringSubmatch(w.Body.String()); v != nil {
		b.csrf = v[1]
	}
	return w.Body.String()
}

func (b *browser) post(path string, f url.Values, status int) string {
	b.t.Helper()
	f.Set("csrf", b.csrf)
	return b.request("POST", path, f, status)
}

func (b *browser) authenticate() {
	b.t.Helper()
	b.request("GET", "/login", nil, 200)
	b.post("/login", url.Values{"key": {strings.Repeat("T", 64)}}, 303)
	b.request("GET", "/domains", nil, 200)
}

func TestLoginLimitsAndRotation(t *testing.T) {
	s, b := setup(t)
	if _, err := New(s, strings.Repeat("字", 63)); err == nil {
		t.Fatal("accepted short key")
	}
	b.request("GET", "/domains", nil, 303)
	b.request("GET", "/login", nil, 200)
	b.request("POST", "/login", url.Values{"key": {strings.Repeat("T", 64)}}, 403)
	for i := 0; i < 8; i++ {
		b.post("/login", url.Values{"key": {"wrong"}}, 401)
	}
	b.post("/login", url.Values{"key": {strings.Repeat("T", 64)}}, 429)
	fresh, err := New(s, strings.Repeat("T", 64))
	if err != nil {
		t.Fatal(err)
	}
	b.h = fresh
	b.authenticate()
	b.request("POST", "/domains/save", url.Values{"csrf": {"incorrect"}}, 403)
	b.h, err = New(s, strings.Repeat("N", 64))
	if err != nil {
		t.Fatal(err)
	}
	b.request("GET", "/clients", nil, 303)
}

func TestPanelFragment(t *testing.T) {
	_, b := setup(t)
	b.authenticate()
	handler := b.h
	b.h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set(panelFragment, "1")
		handler.ServeHTTP(w, r)
	})

	page := b.request("GET", "/clients?new=1&lang=en", nil, 200)
	if !strings.Contains(page, `data-title="Clients · 证驿 CertPost" data-section="clients"`) ||
		!strings.Contains(page, `data-panel-submit`) || strings.Contains(page, "<aside>") ||
		strings.Contains(page, "<html") {
		t.Fatal("expected only the English client form and panel metadata")
	}
	failure := b.post("/clients/save", url.Values{"name": {""}}, 400)
	if !strings.Contains(failure, `data-error-message`) || strings.Contains(failure, "<html") {
		t.Fatal("expected a form error fragment")
	}
	b.post("/clients/save", url.Values{"name": {"edge"}}, 303)
	receipt := b.location
	first := b.request("GET", receipt, nil, 200)
	if !keyPattern.MatchString(first) || keyPattern.MatchString(b.request("GET", receipt, nil, 200)) {
		t.Fatal("the fragment must reveal the new key exactly once")
	}
}

func TestManagedRecords(t *testing.T) {
	s, b := setup(t)
	b.authenticate()
	for _, path := range []string{"/credentials", "/clients", "/domains?new=1", "/credentials?new=1", "/clients?new=1"} {
		b.request("GET", path, nil, 200)
	}
	b.post("/credentials/save", url.Values{"name": {"production"}, "provider": {"cloudflare"}, "token": {"sample-cloudflare-token"}}, 303)
	b.post("/credentials/save", url.Values{"name": {"aliyun"}, "provider": {"alidns"}, "access_key_id": {"id"}, "access_key_secret": {"sample-secret"}}, 303)
	b.post("/credentials/save", url.Values{"id": {"1"}, "name": {"updated"}, "provider": {"cloudflare"}}, 303)
	var secret []byte
	if err := s.DB.QueryRow("SELECT secret FROM credentials WHERE id=1").Scan(&secret); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(secret, []byte("sample-cloudflare-token")) {
		t.Fatal("credential plaintext stored")
	}
	plain, err := s.Open(secret)
	if err != nil || !bytes.Contains(plain, []byte("sample-cloudflare-token")) {
		t.Fatal("renaming lost credential")
	}
	if page := b.request("GET", "/credentials?edit=1", nil, 200); strings.Contains(page, "sample-cloudflare-token") {
		t.Fatal("revealed saved credential")
	}
	b.post("/domains/save", url.Values{"name": {"*.example.com"}, "credential_id": {"1"}}, 400)
	b.post("/domains/save", url.Values{"name": {"*.example.com"}, "credential_id": {"1"}, "auto": {"on"}, "acme_email": {"ops@EXAMPLE.COM"}}, 303)
	b.post("/domains/save", url.Values{"name": {"example.com"}, "credential_id": {"2"}, "acme_email": {"ops@example.com"}}, 400)
	if page := b.request("GET", "/domains?edit=1", nil, 200); !strings.Contains(page, `value="ops@example.com"`) {
		t.Fatal("domain ACME email missing from edit form")
	}
	b.post("/domains/issue", url.Values{"id": {"1"}}, 303)
	b.post("/domains/issue", url.Values{"id": {"1"}}, 303)
	var count int
	if err := s.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE manual=1").Scan(&count); err != nil || count != 1 {
		t.Fatal("duplicate or missing job", err, count)
	}
	if page := b.post("/credentials/delete", url.Values{"id": {"1"}}, 400); !strings.Contains(page, "example.com") {
		t.Fatal("missing referencing domain")
	}
	b.post("/clients/save", url.Values{"name": {"edge"}, "domain_id": {"1"}}, 303)
	first := b.request("GET", b.location, nil, 200)
	key := keyPattern.FindStringSubmatch(first)
	if key == nil {
		t.Fatal("missing one-time token")
	}
	if strings.Contains(b.request("GET", "/clients", nil, 200), key[1]) {
		t.Fatal("token shown twice")
	}
	var hash []byte
	var expires int64
	if err := s.DB.QueryRow("SELECT token_hash,expires_at FROM clients WHERE id=1").Scan(&hash, &expires); err != nil || !bytes.Equal(hash, store.TokenHash(key[1])) {
		t.Fatal("token digest mismatch", err)
	}
	expected, _ := store.Expiry(time.Now(), 3)
	if d := time.Unix(expires, 0).Sub(expected); d < -5*time.Second || d > 5*time.Second {
		t.Fatal("wrong default expiry")
	}
	b.request("GET", "/clients?edit=1", nil, 200)
	b.post("/clients/save", url.Values{"id": {"1"}, "name": {"edge"}, "domain_id": {"999"}}, 400)
	if err := s.DB.QueryRow("SELECT COUNT(*) FROM grants WHERE client_id=1 AND domain_id=1").Scan(&count); err != nil || count != 1 {
		t.Fatal("partial grants update")
	}
	b.post("/clients/revoke", url.Values{"id": {"1"}}, 303)
	if !strings.Contains(b.request("GET", "/clients", nil, 200), "已吊销") {
		t.Fatal("missing revocation")
	}
	b.post("/clients/reset", url.Values{"id": {"1"}, "months": {"12"}}, 303)
	next := keyPattern.FindStringSubmatch(b.request("GET", b.location, nil, 200))
	if next == nil || next[1] == key[1] {
		t.Fatal("reset failed")
	}
	b.post("/clients/save", url.Values{"id": {"1"}, "name": {"edge"}}, 303)
	b.post("/domains/save", url.Values{"id": {"1"}, "credential_id": {"2"}, "acme_email": {"renewal@example.com"}}, 303)
	if page := b.request("GET", "/domains?edit=1", nil, 200); !strings.Contains(page, `value="renewal@example.com"`) {
		t.Fatal("updated ACME email missing from edit form")
	}
	b.post("/credentials/delete", url.Values{"id": {"1"}}, 303)
	b.post("/domains/delete", url.Values{"id": {"1"}}, 303)
	b.post("/clients/delete", url.Values{"id": {"1"}}, 303)
	b.post("/logout", url.Values{}, 303)
	b.request("GET", "/domains", nil, 303)
}

func TestProxySourceIP(t *testing.T) {
	t.Setenv("TRUSTED_PROXY_CIDRS", "127.0.0.1/32")
	_, b := setup(t)
	r := httptest.NewRequest("GET", "https://panel.test/", nil)
	r.RemoteAddr = "198.51.100.10:2222"
	r.Header.Set("X-Real-IP", "192.0.2.5")
	if b.h.(*server).ip(r) != "198.51.100.10" {
		t.Fatal("trusted external proxy header")
	}
	r.RemoteAddr = "127.0.0.1:2222"
	if b.h.(*server).ip(r) != "192.0.2.5" {
		t.Fatal("ignored trusted proxy")
	}
}

func TestClientSetupAndLanguagePreference(t *testing.T) {
	_, b := setup(t)
	version := strings.TrimSpace(versionFile)
	if page := b.request("GET", "/login?lang=en", nil, 200); !strings.Contains(page, `<html lang="en">`) ||
		!strings.Contains(page, "Administrator sign-in") || !strings.Contains(page, `<small class="brand-version">Version `+version+`</small>`) {
		t.Fatal("English sign-in page is missing")
	}
	b.authenticate()
	page := b.request("GET", "/clients?setup=1", nil, 200)
	for _, expected := range []string{
		"Install dependencies", "Install over HTTPS", "https://panel.test", "/downloads/config.example.yaml",
		"apt-get install -y curl ca-certificates", "systemctl enable --now cert-client.timer",
		`aria-label="Linux distribution"`, `distro=debian" aria-current="page"`,
	} {
		if !strings.Contains(page, expected) {
			t.Errorf("English client setup page is missing %q", expected)
		}
	}
	for _, guide := range []struct {
		id, install, schedule, absent string
	}{
		{"el", "dnf install -y ca-certificates /usr/bin/curl", "systemctl enable --now cert-client.timer", "rc-service crond"},
		{"centos7", "yum install -y curl ca-certificates", "systemctl start crond", "systemctl enable --now cert-client.timer"},
		{"alpine", "apk add --no-cache curl ca-certificates", "rc-service crond start", "yum install -y"},
	} {
		page := b.request("GET", "/clients?setup=1&distro="+guide.id, nil, 200)
		if !strings.Contains(page, guide.install) || !strings.Contains(page, guide.schedule) ||
			!strings.Contains(page, `distro=`+guide.id+`" aria-current="page"`) || strings.Contains(page, guide.absent) {
			t.Errorf("client setup shows the wrong instructions for %s", guide.id)
		}
	}
	page = b.request("GET", "/clients?setup=1&distro=alpine&lang=zh-CN", nil, 200)
	if !strings.Contains(page, "安装依赖") || !strings.Contains(page, "apk add --no-cache curl ca-certificates") ||
		!strings.Contains(page, "5 0 * * * /usr/local/bin/cert-client heartbeat") {
		t.Fatal("language switch did not preserve the selected installation instructions")
	}
	if page := b.request("GET", "/clients", nil, 200); !strings.Contains(page, `<html lang="zh-CN">`) ||
		!strings.Contains(page, "安装客户端") || !strings.Contains(page, `<small class="brand-version">版本 `+version+`</small>`) {
		t.Fatal("language preference was not saved")
	}
}
