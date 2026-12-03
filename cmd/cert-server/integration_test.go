package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	"certpanel/internal/admin"
	"certpanel/internal/client"
	"certpanel/internal/store"
	"certpanel/internal/testcerts"
)

// Serve verified HTTPS over net.Pipe so this test also runs on hosts that
// disallow binding TCP ports. The test CA is trusted only by this transport.
type pipeListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func (p *pipeListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
}
func (p *pipeListener) Close() error {
	p.once.Do(func() { close(p.done) })
	return nil
}
func (p *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-p.conns:
		return c, nil
	case <-p.done:
		return nil, net.ErrClosed
	}
}
func (p *pipeListener) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	client, server := net.Pipe()
	select {
	case p.conns <- server:
		return client, nil
	case <-ctx.Done():
		client.Close()
		server.Close()
		return nil, ctx.Err()
	}
}

type browser struct {
	http *http.Client
	base string
}

func (b browser) page(t *testing.T, path string, form url.Values) string {
	t.Helper()
	var resp *http.Response
	var err error
	if form == nil {
		resp, err = b.http.Get(b.base + path)
	} else {
		resp, err = b.http.PostForm(b.base+path, form)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("%s returned %d", path, resp.StatusCode)
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func formValue(t *testing.T, html, pattern string) string {
	t.Helper()
	matches := regexp.MustCompile(pattern).FindStringSubmatch(html)
	if len(matches) != 2 {
		t.Fatalf("form does not contain %s", pattern)
	}
	return matches[1]
}

// Substitute only the CA/worker result, using the same encrypted representation
// read by the production API. The worker has separate DNS-01 and retry tests.
func publishTestVersion(t *testing.T, s *store.Store, b store.Bundle) {
	t.Helper()
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := s.Seal(raw)
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.DB.Exec("UPDATE domains SET version=?, not_after=?, bundle=? WHERE id=? AND name=?", b.Version, b.ExpiresAt.Unix(), ciphertext, b.ID, b.Domain)
	if err != nil {
		t.Fatal(err)
	}
	count, err := res.RowsAffected()
	if err != nil || count != 1 {
		t.Fatal("test publication did not find a matching domain")
	}
}

func TestAdminToClientCertificateLifecycle(t *testing.T) {
	dir := t.TempDir()
	s, err := store.New(filepath.Join(dir, "panel.db"), bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer s.DB.Close()
	key := strings.Repeat("k", 64)
	binaryDir := filepath.Join(dir, "downloads")
	if err := os.Mkdir(binaryDir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLIENT_DOWNLOAD_DIR", binaryDir)
	if err := os.WriteFile(filepath.Join(binaryDir, "cert-client-linux-arm64"), []byte("client artifact"), 0600); err != nil {
		t.Fatal(err)
	}
	adminUI, err := admin.New(s, key)
	if err != nil {
		t.Fatal(err)
	}
	listener := &pipeListener{conns: make(chan net.Conn), done: make(chan struct{})}
	ts := &httptest.Server{Listener: listener, Config: &http.Server{Handler: router(s, adminUI)}}
	ts.StartTLS()
	defer ts.Close()
	tr := ts.Client().Transport.(*http.Transport)
	tr.DialContext = listener.dial
	previous := http.DefaultTransport
	http.DefaultTransport = tr
	t.Cleanup(func() { http.DefaultTransport = previous })
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	b := browser{&http.Client{Transport: tr, Jar: jar}, ts.URL}

	if installer := b.page(t, "/downloads/install.sh", nil); !strings.Contains(installer, "#!/bin/sh") {
		t.Fatal("missing public installer")
	}
	if bundle := b.page(t, "/downloads/cert-client-linux-arm64", nil); bundle != "client artifact" {
		t.Fatal("wrong public client artifact")
	}
	if timer := b.page(t, "/downloads/cert-client-heartbeat.timer", nil); !strings.Contains(timer, "OnCalendar=daily") {
		t.Fatal("missing daily heartbeat schedule")
	}
	const csrfField = `name="csrf" value="([0-9a-f]{64})"`
	loginCSRF := formValue(t, b.page(t, "/login", nil), csrfField)
	mainPage := b.page(t, "/login", url.Values{"csrf": {loginCSRF}, "key": {key}})
	csrf := formValue(t, mainPage, csrfField)
	save := func(path string, f url.Values) string {
		t.Helper()
		f.Set("csrf", csrf)
		return b.page(t, path, f)
	}
	save("/credentials/save", url.Values{"name": {"Scoped credential"}, "provider": {"cloudflare"}, "token": {"test-dns-token"}})
	var credID, domainID, clientID int64
	if err = s.DB.QueryRow("SELECT id FROM credentials WHERE name='Scoped credential'").Scan(&credID); err != nil {
		t.Fatal(err)
	}
	save("/domains/save", url.Values{"name": {"*.example.test"}, "credential_id": {strconv.FormatInt(credID, 10)}, "auto": {"on"}, "acme_email": {"ops@example.org"}})
	if err = s.DB.QueryRow("SELECT d.id FROM domains d JOIN jobs j ON d.id=j.domain_id WHERE d.name='example.test'").Scan(&domainID); err != nil {
		t.Fatal(err)
	}
	allowed := strconv.FormatInt(domainID, 10)
	const issuedKey = `id="issued-key">([0-9a-f]{64})<`
	token := formValue(t, save("/clients/save", url.Values{"name": {"host-a"}, "domain_id": {allowed}}), issuedKey)
	if strings.Contains(b.page(t, "/clients", nil), token) {
		t.Fatal("client token remained visible")
	}
	if err = s.DB.QueryRow("SELECT id FROM clients WHERE name='host-a'").Scan(&clientID); err != nil {
		t.Fatal(err)
	}
	other := formValue(t, save("/clients/save", url.Values{"name": {"host-b"}}), issuedKey)
	path := "/api/v1/certificates/" + allowed + "/bundle"
	assertStatus := func(method, key, path string, code int) {
		t.Helper()
		r, err := http.NewRequest(method, b.base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+key)
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != code {
			t.Fatalf("%s %s: got %d, want %d", method, path, resp.StatusCode, code)
		}
	}
	assertHTTP := func(key, path string, code int) {
		t.Helper()
		assertStatus(http.MethodGet, key, path, code)
	}
	const heartbeatPath = "/api/v1/heartbeat"
	tokenPath := filepath.Join(dir, "token")
	configPath := filepath.Join(dir, "client.yaml")
	out := filepath.Join(dir, "certs")
	reloads := filepath.Join(dir, "reload-count")
	certPath := filepath.Join(dir, "exported-cert.pem")
	keyPath := filepath.Join(dir, "exported-key.pem")
	cfg := fmt.Sprintf(`server_url: %q
token_file: %q
output_dir: %q
deployments:
  example.test:
    fullchain: %q
    privkey: %q
post_sync: |
  test -s %q && test -s %q && echo reload >> %q
`, b.base, tokenPath, out, certPath, keyPath, certPath, keyPath, reloads)
	if err = os.WriteFile(tokenPath, []byte(token), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(configPath, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	if page := b.page(t, "/clients", nil); !strings.Contains(page, "尚未收到心跳") || strings.Contains(page, "client-offline") {
		t.Fatal("new clients should be waiting for their first heartbeat")
	}
	if _, err = s.DB.Exec("UPDATE client_heartbeats SET monitored_since=unixepoch()-172801"); err != nil {
		t.Fatal(err)
	}
	if page := b.page(t, "/clients", nil); strings.Count(page, "client-offline") != 2 {
		t.Fatal("clients without a heartbeat for over 48 hours should be highlighted")
	}
	if err := client.Heartbeat(t.Context(), configPath); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatal("heartbeat touched the certificate output directory")
	}
	if page := b.page(t, "/clients", nil); strings.Count(page, "client-offline") != 1 {
		t.Fatal("heartbeat did not clear its client's offline status")
	}
	assertStatus(http.MethodPost, other, heartbeatPath, 204)
	if _, err = s.DB.Exec("UPDATE client_heartbeats SET last_seen_at=unixepoch()-172801 WHERE client_id=?", clientID); err != nil {
		t.Fatal(err)
	}
	if page := b.page(t, "/clients", nil); strings.Count(page, "client-offline") != 1 {
		t.Fatal("an expired heartbeat was not highlighted")
	}
	var published store.Bundle
	var mountedCert *os.File
	for version := 1; version <= 2; version++ {
		bundle := testcerts.Bundle(t, domainID, "example.test", int64(version))
		published = bundle
		publishTestVersion(t, s, bundle)
		if err := client.Sync(context.Background(), configPath); err != nil {
			t.Fatal(err)
		}
		privateKey, err := os.ReadFile(filepath.Join(out, "example.test", "current", "privkey.pem"))
		if err != nil || string(privateKey) != bundle.Privkey {
			t.Fatal("client key does not match published version")
		}
		for path, expected := range map[string]string{certPath: bundle.Fullchain, keyPath: bundle.Privkey} {
			info, err := os.Lstat(path)
			if err != nil || info.Mode() != 0600 {
				t.Fatalf("expected a regular deployment file with mode 0600 at %s: %v", path, err)
			}
			got, err := os.ReadFile(path)
			if err != nil || string(got) != expected {
				t.Fatalf("incorrect certificate deployment %s: %v", path, err)
			}
		}
		if mountedCert == nil {
			// Like a single-file bind mount, this handle stays on the original inode.
			mountedCert, err = os.Open(certPath)
			if err != nil {
				t.Fatal(err)
			}
			defer mountedCert.Close()
		} else if got, err := io.ReadAll(mountedCert); err != nil || string(got) != bundle.Fullchain {
			t.Fatalf("the original deployment inode did not receive the renewed certificate: %v", err)
		}
		count, err := os.ReadFile(reloads)
		if err != nil || strings.Count(string(count), "reload\n") != version {
			t.Fatal("local reload did not run once per update")
		}
	}
	if page := b.page(t, "/domains?edit="+allowed, nil); !strings.Contains(page, "吊销证书") ||
		!strings.Contains(page, "下载 ZIP") {
		t.Fatal("published certificate actions are missing")
	}
	form := url.Values{"csrf": {csrf}, "id": {allowed}, "version": {published.Version}}
	resp, err := b.http.PostForm(b.base+"/domains/download", form)
	if err != nil {
		t.Fatal(err)
	}
	zipData, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/zip" ||
		!strings.Contains(resp.Header.Get("Content-Disposition"), "example.test.zip") ||
		resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("invalid ZIP response: HTTP %d, %v", resp.StatusCode, err)
	}
	z, err := zip.NewReader(bytes.NewReader(zipData), int64(len(zipData)))
	if err != nil || len(z.File) != 4 {
		t.Fatalf("invalid certificate archive: %v", err)
	}
	for name, expected := range map[string]string{"cert.pem": published.Cert, "chain.pem": published.Chain,
		"fullchain.pem": published.Fullchain, "privkey.pem": published.Privkey} {
		got, err := fs.ReadFile(z, name)
		if err != nil || string(got) != expected {
			t.Fatalf("incorrect ZIP entry %s: %v", name, err)
		}
	}
	if err := client.Sync(context.Background(), configPath); err != nil {
		t.Fatal(err)
	}
	if count, err := os.ReadFile(reloads); err != nil || string(count) != "reload\nreload\n" {
		t.Fatal("unchanged sync ran the hook")
	}
	if err := os.Remove(certPath); err != nil {
		t.Fatal(err)
	}
	if err := client.Sync(context.Background(), configPath); err != nil {
		t.Fatal(err)
	}
	if count, err := os.ReadFile(reloads); err != nil || string(count) != "reload\nreload\nreload\n" {
		t.Fatal("repairing a missing deployment file did not run the hook")
	}
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(out, "example.test", "current", "privkey.pem"), keyPath); err != nil {
		t.Fatal(err)
	}
	if err := client.Sync(context.Background(), configPath); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(keyPath); err != nil || info.Mode() != 0600 {
		t.Fatalf("the legacy deployment link was not replaced with a private regular file: %v", err)
	}
	if got, err := os.ReadFile(keyPath); err != nil || string(got) != published.Privkey {
		t.Fatalf("the migrated deployment has an incorrect private key: %v", err)
	}
	if count, err := os.ReadFile(reloads); err != nil || string(count) != "reload\nreload\nreload\nreload\n" {
		t.Fatal("migrating a legacy deployment link did not run the hook")
	}
	assertHTTP(other, path, 404)
	clientIDString := strconv.FormatInt(clientID, 10)
	save("/clients/save", url.Values{"name": {"host-a"}, "id": {clientIDString}})
	assertHTTP(token, path, 404)
	save("/clients/save", url.Values{"name": {"host-a"}, "id": {clientIDString}, "domain_id": {allowed}})
	assertHTTP(token, path, 200)
	save("/clients/revoke", url.Values{"id": {clientIDString}})
	assertHTTP(token, path, 401)
	assertStatus(http.MethodPost, token, heartbeatPath, 401)
	newKey := formValue(t, save("/clients/reset", url.Values{"id": {clientIDString}, "months": {"6"}}), issuedKey)
	assertHTTP(newKey, path, 200)
	assertHTTP(token, path, 401)
	if audit := b.page(t, "/audit?source=client&lang=en", nil); !strings.Contains(audit, "host-a") ||
		!strings.Contains(audit, "Download certificate") || !strings.Contains(audit, published.Version) ||
		strings.Contains(audit, token) || strings.Contains(audit, "Download ZIP") {
		t.Fatal("client audit filter did not show the expected event metadata")
	}
	if details := b.page(t, "/clients?view="+clientIDString, nil); !strings.Contains(details, "Certificate downloads") ||
		!strings.Contains(details, "example.test") || !strings.Contains(details, published.Version) ||
		!strings.Contains(details, "Success") || strings.Contains(details, published.Privkey) {
		t.Fatal("client certificate details did not show the expected pull history")
	}
	if audit := b.page(t, "/audit?source=admin", nil); !strings.Contains(audit, "Download ZIP") ||
		!strings.Contains(audit, "example.test") || strings.Contains(audit, "test-dns-token") {
		t.Fatal("admin audit filter did not show the expected event metadata")
	}
	stale, err := b.http.PostForm(b.base+"/domains/revoke", url.Values{"id": {allowed}, "version": {"stale"}, "csrf": {csrf}})
	if err != nil {
		t.Fatal(err)
	}
	stale.Body.Close()
	if stale.StatusCode != http.StatusBadRequest {
		t.Fatal("stale revocation request was accepted")
	}
	save("/domains/revoke", form)
	assertHTTP(newKey, path, 404)
	var auto bool
	if err := s.DB.QueryRow("SELECT auto FROM domains WHERE id=?", domainID).Scan(&auto); err != nil || auto {
		t.Fatal("revocation did not pause renewal")
	}
	blocked, err := b.http.PostForm(b.base+"/domains/download", form)
	if err != nil {
		t.Fatal(err)
	}
	blocked.Body.Close()
	if blocked.StatusCode != http.StatusBadRequest {
		t.Fatal("pending revocation did not block ZIP download")
	}
	if pending := b.page(t, "/domains", nil); !strings.Contains(pending, "Revocation pending") {
		t.Fatal("dashboard did not show that revocation is pending")
	}
	if _, err = s.DB.Exec("UPDATE clients SET expires_at=unixepoch()-1 WHERE id=?", clientID); err != nil {
		t.Fatal(err)
	}
	assertHTTP(newKey, path, 401)
	assertHTTP(newKey, "/api/v1/certificates", 401)
	assertStatus(http.MethodPost, newKey, heartbeatPath, 401)
}
