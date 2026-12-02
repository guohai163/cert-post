package issuer

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"certpanel/internal/api"
	"certpanel/internal/client"
	"certpanel/internal/store"
	"github.com/go-acme/lego/v4/challenge/dns01"
)

// The CA looks up the expected token using the registered account's JWK,
// independently of the worker and lego. Each authorization has its own TXT
// value at the same record name. The final certificate uses the real CSR key.
const flowDirectory = "https://ca.example.test"

type flowDNS struct {
	mu      sync.Mutex
	values  map[string]string // record id to value
	created int
}

func (d *flowDNS) Create(_ context.Context, r record) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if r.name != "_acme-challenge.example.org" || r.zone != "example.org" {
		return "", errors.New("wrong challenge name")
	}
	d.created++
	id := strconv.Itoa(d.created)
	d.values[id] = r.value
	return id, nil
}

func (d *flowDNS) Remove(_ context.Context, r record) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.values[r.id] != r.value {
		return errors.New("cleanup removed a different TXT record")
	}
	delete(d.values, r.id)
	return nil
}

func (d *flowDNS) has(value string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, v := range d.values {
		if v == value {
			return true
		}
	}
	return false
}

type flowCA struct {
	mu          sync.Mutex
	dns         *flowDNS
	t           *testing.T
	root        *x509.Certificate
	key         *ecdsa.PrivateKey
	thumb       string
	validated   map[string]bool
	issued      []byte
	orders      int
	revocations int
}

func newFlowCA(t *testing.T, d *flowDNS) *flowCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test issuer"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour), KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &flowCA{dns: d, t: t, root: cert, key: key, validated: map[string]bool{}}
}

// Route the unmodified lego HTTP requests through a local httptest recorder.
// No resolver, CA sockets, or test credentials are needed outside the process.
func (ca *flowCA) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host != "ca.example.test" {
		return nil, fmt.Errorf("unexpected outbound request %s", r.URL.Host)
	}
	ca.mu.Lock()
	defer ca.mu.Unlock()
	w := httptest.NewRecorder()
	w.Header().Set("Replay-Nonce", "YW55LW5vbmNl")
	w.Header().Set("Content-Type", "application/json")
	if err := ca.respond(w, r); err != nil {
		ca.t.Errorf("mock ACME %s: %v", r.URL.Path, err)
		http.Error(w, err.Error(), 400)
	}
	resp := w.Result()
	resp.Request = r
	return resp, nil
}

type wireObject = map[string]any
type wireJWS struct{ Protected, Payload string }

func (ca *flowCA) respond(w http.ResponseWriter, r *http.Request) error {
	base := flowDirectory
	write := func(v any) error { return json.NewEncoder(w).Encode(v) }
	var msg wireJWS
	var data []byte
	if r.Method == "POST" {
		defer r.Body.Close()
		if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
			return err
		}
		var err error
		data, err = base64.RawURLEncoding.DecodeString(msg.Payload)
		if err != nil {
			return err
		}
	}
	switch r.URL.Path {
	case "/dir":
		return write(wireObject{"newNonce": base + "/nonce", "newAccount": base + "/new-account", "newOrder": base + "/order", "revokeCert": base + "/revoke", "meta": wireObject{"termsOfService": base + "/tos"}})
	case "/nonce":
		w.WriteHeader(200)
		return nil
	case "/new-account":
		raw, err := base64.RawURLEncoding.DecodeString(msg.Protected)
		if err != nil {
			return err
		}
		var header struct{ JWK map[string]string }
		if err := json.Unmarshal(raw, &header); err != nil {
			return err
		}
		// RFC 7638 canonical JWK thumbprint includes only public key members.
		canonical := map[string]string{}
		for _, field := range []string{"kty", "crv", "x", "y", "e", "n"} {
			if v, ok := header.JWK[field]; ok {
				canonical[field] = v
			}
		}
		if len(canonical) < 3 {
			return errors.New("missing public account key")
		}
		jwk, err := json.Marshal(canonical)
		if err != nil {
			return err
		}
		digest := sha256.Sum256(jwk)
		ca.thumb = base64.RawURLEncoding.EncodeToString(digest[:])
		w.Header().Set("Location", base+"/account/1")
		w.WriteHeader(201)
		return write(wireObject{"status": "valid"})
	case "/order":
		var order struct {
			Identifiers []struct{ Type, Value string }
		}
		if err := json.Unmarshal(data, &order); err != nil {
			return err
		}
		names := []string{}
		for _, id := range order.Identifiers {
			if id.Type == "dns" {
				names = append(names, id.Value)
			}
		}
		if !flowNames(names) {
			return errors.New("order does not request apex and wildcard")
		}
		ca.orders++
		ca.validated = map[string]bool{}
		w.Header().Set("Location", base+"/orders/1")
		w.WriteHeader(201)
		return write(wireObject{"status": "pending", "identifiers": order.Identifiers, "authorizations": []string{base + "/auth/apex", base + "/auth/wild"}, "finalize": base + "/finalize"})
	case "/auth/apex", "/auth/wild":
		id := strings.TrimPrefix(r.URL.Path, "/auth/")
		return write(wireObject{"status": "pending", "identifier": wireObject{"type": "dns", "value": "example.org"}, "wildcard": id == "wild", "challenges": []wireObject{{"type": "dns-01", "status": "pending", "token": "token-" + id, "url": base + "/challenge/" + id}}})
	case "/challenge/apex", "/challenge/wild":
		id := strings.TrimPrefix(r.URL.Path, "/challenge/")
		sum := sha256.Sum256([]byte("token-" + id + "." + ca.thumb))
		if !ca.dns.has(base64.RawURLEncoding.EncodeToString(sum[:])) {
			return errors.New("CA could not resolve its expected challenge")
		}
		ca.validated[id] = true
		w.Header().Set("Link", "<"+base+"/auth/"+id+">;rel=\"up\"")
		return write(wireObject{"status": "valid", "type": "dns-01", "url": base + r.URL.Path, "token": "token-" + id})
	case "/finalize":
		if !ca.validated["apex"] || !ca.validated["wild"] {
			return errors.New("finalized before validating both challenges")
		}
		var message struct{ CSR string }
		if err := json.Unmarshal(data, &message); err != nil {
			return err
		}
		der, err := base64.RawURLEncoding.DecodeString(message.CSR)
		if err != nil {
			return err
		}
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil {
			return err
		}
		if err = csr.CheckSignature(); err != nil {
			return err
		}
		if !flowNames(csr.DNSNames) {
			return errors.New("CSR missing requested names")
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(ca.orders + 1)), Subject: csr.Subject, DNSNames: csr.DNSNames, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(90 * 24 * time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
		cert, err := x509.CreateCertificate(rand.Reader, leaf, ca.root, csr.PublicKey, ca.key)
		if err != nil {
			return err
		}
		ca.issued = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.root.Raw})...)
		return write(wireObject{"status": "valid", "certificate": base + "/cert"})
	case "/cert":
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, err := w.Write(ca.issued)
		return err
	case "/revoke":
		var body struct{ Certificate string }
		if err := json.Unmarshal(data, &body); err != nil {
			return err
		}
		cert, _ := pem.Decode(ca.issued)
		if cert == nil || body.Certificate != base64.RawURLEncoding.EncodeToString(cert.Bytes) {
			return errors.New("revocation requested for the wrong certificate")
		}
		protected, err := base64.RawURLEncoding.DecodeString(msg.Protected)
		if err != nil {
			return err
		}
		var header struct{ Kid string }
		if err := json.Unmarshal(protected, &header); err != nil || header.Kid != base+"/account/1" {
			return errors.New("revocation did not use the original issuing account")
		}
		ca.revocations++
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusBadRequest)
		if ca.revocations == 1 {
			return write(wireObject{"type": "urn:ietf:params:acme:error:unauthorized", "status": 400})
		}
		return write(wireObject{"type": "urn:ietf:params:acme:error:alreadyRevoked", "status": 400})
	default:
		return fmt.Errorf("unexpected endpoint %s", r.URL.Path)
	}
}

func flowNames(names []string) bool {
	return len(names) == 2 && slices.Contains(names, "example.org") && slices.Contains(names, "*.example.org")
}

func TestLegoDNSOrderAndCertificatePublication(t *testing.T) {
	t.Setenv("LEGO_DISABLE_CNAME_SUPPORT", "true")
	s, err := store.New(filepath.Join(t.TempDir(), "flow.sqlite"), bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer s.DB.Close()
	dns := &flowDNS{values: map[string]string{"unrelated": "existing-record"}}
	ca := newFlowCA(t, dns)
	worker, err := New(s, "admin@example.org", flowDirectory+"/dir")
	if err != nil {
		t.Fatal(err)
	}
	worker.httpClient = &http.Client{Transport: ca}
	worker.poll = time.Millisecond
	worker.propagation = 50 * time.Millisecond
	worker.dnsAPI = func(provider string, credentials store.DNSSecret) (recordAPI, error) {
		if provider != "cloudflare" || credentials.Token != "flow-token" {
			return nil, errors.New("wrong credentials")
		}
		return dns, nil
	}
	worker.resolve = func(domain, auth string) (string, string, string, error) {
		info := dns01.GetChallengeInfo(domain, auth)
		return dns01.UnFqdn(info.FQDN), "example.org", info.Value, nil
	}
	worker.checkOptions = []dns01.ChallengeOption{dns01.WrapPreCheck(func(_, fqdn, value string, _ dns01.PreCheckFunc) (bool, error) {
		return fqdn == "_acme-challenge.example.org." && dns.has(value), nil
	})}

	raw, err := s.Seal([]byte(`{"token":"flow-token"}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.DB.Exec("INSERT INTO credentials(name,provider,secret) VALUES ('account','cloudflare',?)", raw); err != nil {
		t.Fatal(err)
	}
	if _, err = s.DB.Exec("INSERT INTO domains(name,credential_id,auto,acme_email) VALUES ('example.org',1,1,'admin@example.org')"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.DB.Exec("INSERT INTO jobs(domain_id,run_at) VALUES(1,0)"); err != nil {
		t.Fatal(err)
	}
	done, err := worker.step(t.Context())
	if err != nil || !done {
		t.Fatalf("process order = %v, %v", done, err)
	}
	var sealed []byte
	var version, msg string
	var renew int64
	if err = s.DB.QueryRow("SELECT bundle,version,renew_at,last_result FROM domains WHERE id=1").Scan(&sealed, &version, &renew, &msg); err != nil {
		t.Fatal(err)
	}
	if len(sealed) == 0 {
		t.Fatalf("certificate was not published: %s", msg)
	}
	clear, err := s.Open(sealed)
	if err != nil {
		t.Fatal(err)
	}
	var b store.Bundle
	if err = json.Unmarshal(clear, &b); err != nil {
		t.Fatal(err)
	}
	if err = store.ValidateBundle(b, time.Now()); err != nil {
		t.Fatal(err)
	}
	if version != b.Version || renew <= time.Now().Unix() || renew >= b.ExpiresAt.Unix() {
		t.Fatal("incorrect version or renewal time")
	}
	if dns.created != 2 || len(dns.values) != 1 || dns.values["unrelated"] != "existing-record" {
		t.Fatal("did not clean exactly the two challenge records")
	}
	for _, table := range []string{"jobs", "challenges"} {
		var n int
		if err = s.DB.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&n); err != nil || n != 0 {
			t.Fatalf("%s: count=%d err=%v", table, n, err)
		}
	}
	// Read the same stored bundle through the authorized public API and install it.
	host := newFlowHost(t, s)
	host.sync(t, version, 1)
	if _, err = s.DB.Exec("UPDATE domains SET renew_at=0 WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	done, err = worker.step(t.Context())
	if err != nil || !done {
		t.Fatalf("scheduled renewal = %v, %v", done, err)
	}
	if err = s.DB.QueryRow("SELECT bundle,version FROM domains WHERE id=1").Scan(&sealed, &version); err != nil {
		t.Fatal(err)
	}
	if version == b.Version {
		t.Fatal("successful renewal did not publish a new version")
	}
	host.sync(t, version, 2)

	// A follow-up order that cannot observe propagation must only change the job.
	worker.checkOptions = []dns01.ChallengeOption{dns01.WrapPreCheck(func(_, _, _ string, _ dns01.PreCheckFunc) (bool, error) { return false, nil })}
	if _, err = s.DB.Exec("INSERT INTO jobs(domain_id,run_at,manual) VALUES(1,0,1)"); err != nil {
		t.Fatal(err)
	}
	done, err = worker.step(t.Context())
	if err != nil || !done {
		t.Fatalf("process failed renewal = %v, %v", done, err)
	}
	var after []byte
	var afterVersion string
	if err = s.DB.QueryRow("SELECT bundle,version,last_result FROM domains WHERE id=1").Scan(&after, &afterVersion, &msg); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sealed, after) || afterVersion != version || !strings.Contains(msg, "传播") {
		t.Fatalf("failed renewal did not preserve published version or report propagation: %s", msg)
	}
	var attempt int
	var nextRun int64
	var state string
	if err = s.DB.QueryRow("SELECT state,attempt,run_at FROM jobs WHERE domain_id=1").Scan(&state, &attempt, &nextRun); err != nil {
		t.Fatal(err)
	}
	if state != "queued" || attempt != 1 || nextRun <= time.Now().Unix() {
		t.Fatal("manual renewal was not rescheduled with backoff")
	}
	if dns.created != 6 || len(dns.values) != 1 || dns.values["unrelated"] != "existing-record" {
		t.Fatal("failed renewal left challenge records behind")
	}
	// A newly installed client can still download the last successful version.
	newFlowHost(t, s).sync(t, version, 1)

	if _, err := s.DB.Exec(`DELETE FROM jobs WHERE domain_id=1;
		UPDATE domains SET auto=0,acme_email='other@example.org' WHERE id=1;
		INSERT INTO certificate_revocations(domain_id,version,requested_at,retry_at)
		SELECT id,version,unixepoch(),0 FROM domains WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	worker.directory = "https://other-ca.example.test/directory"
	if done, err := worker.step(t.Context()); err != nil || !done {
		t.Fatalf("first revocation attempt: %v, %v", done, err)
	}
	var pending bool
	if err := s.DB.QueryRow(`SELECT confirmed_at=0 AND attempts=1 AND retry_at>unixepoch() FROM certificate_revocations`).Scan(&pending); err != nil || !pending {
		t.Fatal("failed revocation was not scheduled for retry", err)
	}
	if _, err := s.DB.Exec("UPDATE certificate_revocations SET retry_at=0"); err != nil {
		t.Fatal(err)
	}
	if done, err := worker.step(t.Context()); err != nil || !done {
		t.Fatalf("revocation retry: %v, %v", done, err)
	}
	var confirmed, removed bool
	if err := s.DB.QueryRow(`SELECT r.confirmed_at>0,d.bundle IS NULL FROM certificate_revocations r
		JOIN domains d ON d.id=r.domain_id`).Scan(&confirmed, &removed); err != nil || !confirmed || !removed {
		t.Fatal("CA-confirmed revocation did not remove the published bundle", err)
	}
	var count int
	if err := s.DB.QueryRow(`SELECT count(*) FROM audit_events WHERE source='system'
		AND action='certificates.revoke' AND version=?`, version).Scan(&count); err != nil || count != 2 {
		t.Fatal("expected a system audit event for each revocation attempt", err)
	}
}

func TestACMEAccountsByEmail(t *testing.T) {
	s, err := store.New(filepath.Join(t.TempDir(), "accounts"), bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer s.DB.Close()
	directory := flowDirectory + "/dir"
	w, err := New(s, "", directory)
	if err != nil {
		t.Fatal(err)
	}
	w.httpClient = &http.Client{Transport: newFlowCA(t, &flowDNS{})}

	accountFor := func(email string) account {
		t.Helper()
		if _, _, err := w.client(t.Context(), email); err != nil {
			t.Fatal(err)
		}
		var sealed []byte
		if err := s.DB.QueryRow("SELECT data FROM acme_accounts WHERE directory=? AND email=?", directory, email).Scan(&sealed); err != nil {
			t.Fatal(err)
		}
		var a account
		if err := w.decode(sealed, &a); err != nil {
			t.Fatal(err)
		}
		if a.Email != email || a.Registration == nil {
			t.Fatalf("unexpected ACME account for %s", email)
		}
		return a
	}

	first := accountFor("first@example.org")
	second := accountFor("second@example.org")
	if bytes.Equal(first.Key, second.Key) {
		t.Fatal("different contact emails used the same ACME account key")
	}
	if !bytes.Equal(first.Key, accountFor(first.Email).Key) {
		t.Fatal("reusing the same email generated a new ACME account key")
	}
}

func TestLegacyACMEAccountMigration(t *testing.T) {
	s, err := store.New(filepath.Join(t.TempDir(), "legacy"), bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer s.DB.Close()
	directory := flowDirectory + "/dir"
	legacy := account{Email: "legacy@example.org", Key: []byte("legacy account key")}
	before := &Worker{store: s}
	sealed, err := before.encode(&legacy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.DB.Exec("INSERT INTO accounts(directory,data) VALUES(?,?)", directory, sealed); err != nil {
		t.Fatal(err)
	}
	if _, err = s.DB.Exec(`INSERT INTO credentials(name,provider,secret) VALUES('test','cloudflare',x'00');
		INSERT INTO domains(name,credential_id) VALUES('example.org',1);`); err != nil {
		t.Fatal(err)
	}
	w, err := New(s, "different@example.org", directory)
	if err != nil {
		t.Fatal(err)
	}
	var email string
	if err = s.DB.QueryRow("SELECT acme_email FROM domains WHERE id=1").Scan(&email); err != nil || email != legacy.Email {
		t.Fatalf("existing domain has email %q, error %v", email, err)
	}
	if err = s.DB.QueryRow("SELECT data FROM acme_accounts WHERE directory=? AND email=?", directory, email).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	var migrated account
	if err = w.decode(sealed, &migrated); err != nil || !bytes.Equal(migrated.Key, legacy.Key) {
		t.Fatalf("legacy account was not preserved: %v", err)
	}
	if _, err = New(s, "", directory); err != nil {
		t.Fatalf("reopening migrated database: %v", err)
	}
}

type apiTransport struct{ http.Handler }

func (a apiTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Host != "panel.example.test" {
		return nil, fmt.Errorf("unexpected client request %s", req.URL.Host)
	}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)
	return w.Result(), nil
}

type flowHost struct {
	config, output, reloadLog string
}

func newFlowHost(t *testing.T, s *store.Store) flowHost {
	t.Helper()
	key, err := store.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	host := flowHost{config: filepath.Join(root, "client.json"), output: filepath.Join(root, "certs"), reloadLog: filepath.Join(root, "reload.log")}
	tokenPath := filepath.Join(root, "token")
	if err = os.WriteFile(tokenPath, []byte(key), 0600); err != nil {
		t.Fatal(err)
	}
	res, err := s.DB.Exec("INSERT INTO clients(name,token_hash,expires_at) VALUES(?,?,?)", root, store.TokenHash(key), time.Now().Add(time.Hour).Unix())
	if err != nil {
		t.Fatal(err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.DB.Exec("INSERT INTO grants(client_id,domain_id) VALUES(?,1)", id); err != nil {
		t.Fatal(err)
	}
	config, err := json.Marshal(map[string]any{"server_url": "https://panel.example.test", "token_file": tokenPath, "output_dir": host.output, "reload_command": []string{"/bin/sh", "-c", `echo reload >> "$1"`, "reload", host.reloadLog}})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(host.config, config, 0600); err != nil {
		t.Fatal(err)
	}
	old := http.DefaultTransport
	http.DefaultTransport = apiTransport{api.New(s)}
	t.Cleanup(func() { http.DefaultTransport = old })
	return host
}

func (h flowHost) sync(t *testing.T, version string, reloads int) {
	t.Helper()
	if err := client.Sync(t.Context(), h.config); err != nil {
		t.Fatal(err)
	}
	current := filepath.Join(h.output, "example.org", "current")
	if got, err := os.Readlink(current); err != nil || got != version {
		t.Fatalf("installed version = %q, %v", got, err)
	}
	for _, name := range []string{"cert.pem", "chain.pem", "fullchain.pem", "privkey.pem"} {
		f, err := os.Stat(filepath.Join(current, name))
		if err != nil || f.Size() == 0 || (name == "privkey.pem" && f.Mode().Perm() != 0600) {
			t.Fatalf("bad %s installation: %v", name, err)
		}
	}
	log, err := os.ReadFile(h.reloadLog)
	if err != nil || string(log) != strings.Repeat("reload\n", reloads) {
		t.Fatalf("unexpected reload history %q: %v", log, err)
	}
}
