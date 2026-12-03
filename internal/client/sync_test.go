package client

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"certpanel/internal/protocol"
	"certpanel/internal/testcerts"
)

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSyncPublishesCompleteBatchAndRetriesReload(t *testing.T) {
	tmp := t.TempDir()
	reloads := filepath.Join(tmp, "reloads")
	block := filepath.Join(tmp, "fail-command")
	token := strings.Repeat("a", 64)
	tokenPath := filepath.Join(tmp, "token")
	if err := os.WriteFile(tokenPath, []byte(token+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config{ServerURL: "https://example.test", OutputDir: filepath.Join(tmp, "certs"), TokenFile: tokenPath, ReloadCommand: []string{"/bin/sh", "-c", `echo reload >> "$1"; test ! -e "$2"`, "reload", reloads, block}}
	deployedFirst := filepath.Join(tmp, "nginx-data", "tls", "one.example", "fullchain.pem")
	cfg.Deployments = map[string]deployment{"one.example": {Fullchain: deployedFirst}}
	raw, _ := json.Marshal(cfg)
	configPath := filepath.Join(tmp, "config.json")
	if err := os.WriteFile(configPath, raw, 0600); err != nil {
		t.Fatal(err)
	}

	first := testcerts.Bundle(t, 1, "one.example", 1)
	second := testcerts.Bundle(t, 2, "two.example", 2)
	bundles := []protocol.Bundle{first, second}
	badDownload := false
	requests := 0
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	http.DefaultTransport = transportFunc(func(req *http.Request) (*http.Response, error) {
		if req.Header.Get("Authorization") != "Bearer "+token {
			t.Fatal("missing token")
		}
		var body []byte
		if req.URL.Path == "/api/v1/certificates" {
			body, _ = json.Marshal(map[string]any{"certificates": []protocol.Certificate{bundles[0].Certificate, bundles[1].Certificate}})
		} else {
			var found bool
			for _, b := range bundles {
				if req.URL.Path == fmt.Sprintf("/api/v1/certificates/%d/bundle", b.ID) {
					body, _ = json.Marshal(b)
					if badDownload && b.ID == 2 {
						body = body[:len(body)/2]
					}
					requests++
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("unknown route %q", req.URL.Path)
			}
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(body))), Header: make(http.Header)}, nil
	})
	run := func(wantSuccess bool) {
		t.Helper()
		err := Sync(context.Background(), configPath)
		if (err == nil) != wantSuccess {
			t.Fatalf("Sync error: %v", err)
		}
	}
	checked := func(b protocol.Bundle) {
		t.Helper()
		here := filepath.Join(cfg.OutputDir, b.Domain, "current")
		version, err := os.Readlink(here)
		if err != nil || version != b.Version {
			t.Fatalf("wrong local version %q: %v", version, err)
		}
		for name, expected := range map[string]string{"cert.pem": b.Cert, "chain.pem": b.Chain, "fullchain.pem": b.Fullchain, "privkey.pem": b.Privkey} {
			path := filepath.Join(here, name)
			data, err := os.ReadFile(path)
			if err != nil || string(data) != expected {
				t.Fatalf("%s mismatch: %v", name, err)
			}
			mode, err := os.Stat(path)
			if err != nil || mode.Mode().Perm() != 0600 {
				t.Fatalf("unexpected file mode on %s", name)
			}
		}
		if b.Domain == first.Domain {
			data, err := os.ReadFile(deployedFirst)
			if err != nil || string(data) != b.Fullchain {
				t.Fatalf("deployed fullchain does not match the active version: %v", err)
			}
		}
	}
	assertReloads := func(n int) {
		t.Helper()
		data, err := os.ReadFile(reloads)
		if err != nil || strings.Count(string(data), "reload\n") != n {
			t.Fatalf("reload count %q: %v", data, err)
		}
	}
	run(true)
	checked(first)
	checked(second)
	assertReloads(1)
	run(true)
	if requests != 2 {
		t.Fatal("downloaded unchanged versions")
	}
	assertReloads(1)

	bundles[0] = testcerts.Bundle(t, 1, "one.example", 3)
	bundles[1] = testcerts.Bundle(t, 2, "two.example", 4)
	badDownload = true
	run(false)
	checked(first)
	checked(second)
	assertReloads(1)

	badDownload = false
	if err := os.WriteFile(block, nil, 0600); err != nil {
		t.Fatal(err)
	}
	run(false)
	checked(bundles[0])
	checked(bundles[1])
	assertReloads(2)
	if err := os.Remove(block); err != nil {
		t.Fatal(err)
	}
	priorRequests := requests
	run(true)
	run(true)
	if priorRequests != requests {
		t.Fatal("redownloaded after reload failure")
	}
	assertReloads(3)
}

func TestConfigRequiresHTTPS(t *testing.T) {
	file := filepath.Join(t.TempDir(), "config")
	for _, addr := range []string{"http://certs.example", "https://name:pass@certs.example", "https://certs.example?q=x"} {
		cfg, _ := json.Marshal(config{ServerURL: addr, TokenFile: "/etc/token", OutputDir: "/var/lib/certs"})
		if err := os.WriteFile(file, cfg, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readConfig(file); err == nil {
			t.Fatal("accepted invalid server address")
		}
	}
}
