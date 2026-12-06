package issuer

import (
	"bytes"
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"certpanel/internal/store"
)

type dnsFixture struct {
	t        *testing.T
	provider string
	records  map[string]string
	lastID   int
}

func (f *dnsFixture) Call(req *http.Request, _ *http.Transport) (*http.Response, error) {
	return f.RoundTrip(req)
}
func (f *dnsFixture) RoundTrip(req *http.Request) (*http.Response, error) {
	var payload any
	response := httptest.NewRecorder()
	response.Header().Set("Content-Type", "application/json")
	const name = "_acme-challenge.example.org"
	if f.provider == "cloudflare" {
		if req.Header.Get("Authorization") != "Bearer test-credential" {
			f.t.Fatal("missing bearer")
		}
		var result any
		switch {
		case req.URL.Path == "/zones" && req.URL.Query().Get("name") == "example.org":
			result = []map[string]string{{"id": "zone1", "name": "example.org"}}
		case req.Method == http.MethodGet && req.URL.Path == "/zones/zone1/dns_records":
			items := []map[string]string{}
			for id, value := range f.records {
				items = append(items, map[string]string{"id": id, "name": name, "type": "TXT", "content": value})
			}
			result = items
		case req.Method == http.MethodPost && req.URL.Path == "/zones/zone1/dns_records":
			var body struct{ Name, Type, Content string }
			if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
				f.t.Fatal(err)
			}
			if body.Name != name || body.Type != "TXT" {
				f.t.Fatal(body)
			}
			f.lastID++
			id := strconv.Itoa(f.lastID)
			f.records[id] = body.Content
			result = map[string]string{"id": id}
		case req.Method == http.MethodDelete && strings.HasPrefix(req.URL.Path, "/zones/zone1/dns_records/"):
			id := strings.TrimPrefix(req.URL.Path, "/zones/zone1/dns_records/")
			delete(f.records, id)
			result = map[string]string{"id": id}
		default:
			f.t.Fatalf("unexpected CF operation %s %s", req.Method, req.URL.Path)
		}
		payload = map[string]any{"success": true, "result": result}
	} else if f.provider == "dnspod" {
		payload = map[string]any{"Response": f.dnsPodResponse(req)}
	} else {
		if req.URL.Host != "alidns.aliyuncs.com" || req.Header.Get("Authorization") == "" {
			f.t.Fatal("AliDNS endpoint or signature missing")
		}
		q := req.URL.Query()
		action := req.Header.Get("x-acs-action")
		if action == "" && len(req.Header["x-acs-action"]) > 0 {
			action = req.Header["x-acs-action"][0]
		}
		switch action {
		case "AddDomainRecord":
			if q.Get("DomainName") != "example.org" || q.Get("RR") != "_acme-challenge" || q.Get("Type") != "TXT" {
				f.t.Fatal("bad AliDNS add parameters")
			}
			f.lastID++
			id := strconv.Itoa(f.lastID)
			f.records[id] = q.Get("Value")
			payload = map[string]string{"RecordId": id}
		case "DescribeDomainRecords":
			if q.Get("ValueKeyWord") == "" || q.Get("RRKeyWord") != "_acme-challenge" {
				f.t.Fatal("unscoped AliDNS search")
			}
			// Include nonmatching records to check that filtering remains safe.
			var items []map[string]string
			for id, value := range f.records {
				items = append(items, map[string]string{"RecordId": id, "RR": "_acme-challenge", "Type": "TXT", "Value": value})
			}
			payload = map[string]any{"DomainRecords": map[string]any{"Record": items}, "TotalCount": len(items)}
		case "DeleteDomainRecord":
			delete(f.records, q.Get("RecordId"))
			payload = map[string]string{"RequestId": "test"}
		default:
			f.t.Fatalf("unexpected AliDNS operation %s", req.Header.Get("x-acs-action"))
		}
	}
	if err := json.NewEncoder(response).Encode(payload); err != nil {
		return nil, err
	}
	return response.Result(), nil
}

func (f *dnsFixture) dnsPodResponse(req *http.Request) any {
	f.t.Helper()
	if req.URL.Host != "dnspod.tencentcloudapi.com" || req.Method != http.MethodPost ||
		!strings.HasPrefix(req.Header.Get("Authorization"), "TC3-HMAC-SHA256 Credential=test-secret-id/") {
		f.t.Fatal("expected a signed DNSPod request")
	}
	var body struct {
		Domain, SubDomain, RecordType, RecordLine, Value string
		RecordID, Offset                                 int
	}
	if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
		f.t.Fatal(err)
	}
	if body.Domain != "example.org" {
		f.t.Fatal("unexpected DNSPod zone")
	}
	switch req.Header.Get("X-TC-Action") {
	case "CreateRecord":
		if body.SubDomain != "_acme-challenge" || body.RecordType != "TXT" || body.RecordLine != "默认" {
			f.t.Fatal("unexpected DNSPod create parameters")
		}
		f.lastID++
		f.records[strconv.Itoa(f.lastID)] = body.Value
		return map[string]int{"RecordId": f.lastID}
	case "DescribeRecordList":
		if body.SubDomain != "_acme-challenge" || body.RecordType != "TXT" {
			f.t.Fatal("unscoped DNSPod search")
		}
		var ids []string
		for id := range f.records {
			ids = append(ids, id)
		}
		sort.Sort(sort.Reverse(sort.StringSlice(ids)))
		id := ids[body.Offset]
		number := 99
		if id != "outside" {
			number, _ = strconv.Atoi(id)
		}
		return map[string]any{"RecordCountInfo": map[string]int{"TotalCount": len(ids)}, "RecordList": []any{
			map[string]any{"RecordId": number, "Name": "_acme-challenge", "Type": "TXT", "Value": f.records[id]},
		}}
	case "DeleteRecord":
		if body.RecordID == 99 {
			f.t.Fatal("attempted to delete an unrelated TXT record")
		}
		delete(f.records, strconv.Itoa(body.RecordID))
		return map[string]string{"RequestId": "test"}
	default:
		f.t.Fatalf("unexpected DNSPod action %s", req.Header.Get("X-TC-Action"))
		return nil
	}
}

func TestDNSAdaptersRecoverInterruptedChallenges(t *testing.T) {
	for _, kind := range []string{"cloudflare", "alidns", "dnspod"} {
		t.Run(kind, func(t *testing.T) {
			db := filepath.Join(t.TempDir(), "db")
			key := bytes.Repeat([]byte{2}, 32)
			fixture := &dnsFixture{t: t, provider: kind, records: map[string]string{"outside": "another user's challenge"}}
			newWorker := func() *Worker {
				s, err := store.New(db, key)
				if err != nil {
					t.Fatal(err)
				}
				w, err := New(s, "test@example.org", "")
				if err != nil {
					t.Fatal(err)
				}
				w.dnsAPI = func(kind string, secret store.DNSSecret) (recordAPI, error) {
					api, err := newDNSAPI(kind, secret)
					if err != nil {
						return nil, err
					}
					switch a := api.(type) {
					case *cloudflareAPI:
						a.base = "https://cloudflare.test"
						a.client.Transport = fixture
					case *alicloudAPI:
						a.client.HttpClient = fixture
					case *dnsPodAPI:
						return newDNSPodAPI(secret, fixture), nil
					}
					return api, nil
				}
				return w
			}
			w := newWorker()
			cred := store.DNSSecret{Token: "test-credential", AccessKeyID: "test-key-id", AccessKeySecret: "test-secret", SecretID: "test-secret-id", SecretKey: "test-secret-key"}
			encrypted, err := w.encode(cred)
			if err != nil {
				t.Fatal(err)
			}
			api, err := w.provider(kind, encrypted)
			if err != nil {
				t.Fatal(err)
			}
			p := dnsChallenge{w: w, job: job{id: 7, provider: kind, secret: encrypted}, api: api, resolve: func(domain, auth string) (string, string, string, error) {
				return "_acme-challenge." + domain, domain, challengeValue(auth), nil
			}}
			if err = p.Present("example.org", "token-a", "auth-a"); err != nil {
				t.Fatal(err)
			}
			if err = p.Present("example.org", "token-b", "auth-b"); err != nil {
				t.Fatal(err)
			}
			if len(fixture.records) != 3 {
				t.Fatal("missing simultaneous wildcard and base TXT values")
			}
			if err = p.CleanUp("example.org", "token-a", "auth-a"); err != nil {
				t.Fatal(err)
			}
			if len(fixture.records) != 2 || fixture.records["2"] == "" {
				t.Fatal("cleaning one challenge removed another")
			}
			// Simulate a crash after the remote create, before the local ID was saved.
			if _, err = w.store.DB.Exec("UPDATE challenges SET record_id=''"); err != nil {
				t.Fatal(err)
			}
			w.store.DB.Close()
			w = newWorker()
			defer w.store.DB.Close()
			if _, err = w.step(t.Context()); err != nil {
				t.Fatal(err)
			}
			if len(fixture.records) != 1 || fixture.records["outside"] == "" {
				t.Fatal("recovery failed to clean only the owned value")
			}
			var n int
			if err = w.store.DB.QueryRow("SELECT count(*) FROM challenges").Scan(&n); err != nil || n != 0 {
				t.Fatalf("unfinished cleanup: %d %v", n, err)
			}
		})
	}
}

func TestClaimAndRestart(t *testing.T) {
	s, err := store.New(filepath.Join(t.TempDir(), "jobs"), bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer s.DB.Close()
	w, err := New(s, "test@example.org", "")
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.DB.Exec(`INSERT INTO credentials(name,provider,secret) VALUES('test','cloudflare',x'00');
 INSERT INTO domains(name,credential_id,auto,acme_email) VALUES('example.org',1,1,'test@example.org'),('disabled.example.org',1,0,'test@example.org')`)
	if err != nil {
		t.Fatal(err)
	}
	j, err := w.claim(t.Context())
	if err != nil || j.id != 1 {
		t.Fatalf("initial claim %d %v", j.id, err)
	}
	if _, err = w.claim(t.Context()); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("duplicate claim %v", err)
	}
	// This abandoned running job must be reclaimed on service restart and move to backoff.
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	for {
		var state string
		var attempt int
		var next int64
		if err = s.DB.QueryRow("SELECT state,attempt,run_at FROM jobs WHERE domain_id=1").Scan(&state, &attempt, &next); err != nil {
			t.Fatal(err)
		}
		if attempt == 1 && state == "queued" && next > time.Now().Unix() {
			break
		}
		select {
		case err = <-done:
			t.Fatalf("worker exited early: %v", err)
		case <-time.After(time.Millisecond * 2):
		}
	}
	cancel()
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	if _, err = w.claim(t.Context()); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("backoff ignored")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestARICadenceAndFallback(t *testing.T) {
	s, err := store.New(filepath.Join(t.TempDir(), "ari"), bytes.Repeat([]byte{4}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer s.DB.Close()
	w, err := New(s, "test@example.org", flowDirectory+"/dir")
	if err != nil {
		t.Fatal(err)
	}
	ca := newFlowCA(t, &flowDNS{})
	now := time.Now().UTC().Truncate(time.Second)
	start, end := now.Add(24*time.Hour), now.Add(25*time.Hour)
	polls := 0
	w.httpClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		rec.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/dir":
			err := json.NewEncoder(rec).Encode(map[string]string{"newNonce": flowDirectory + "/nonce", "newAccount": flowDirectory + "/new-account", "newOrder": flowDirectory + "/order", "renewalInfo": flowDirectory + "/ari"})
			if err != nil {
				return nil, err
			}
		case strings.HasPrefix(r.URL.Path, "/ari/"):
			polls++
			err := json.NewEncoder(rec).Encode(map[string]any{"suggestedWindow": map[string]time.Time{"start": start, "end": end}})
			if err != nil {
				return nil, err
			}
		default:
			return ca.RoundTrip(r)
		}
		return rec.Result(), nil
	})}
	b := store.Bundle{Certificate: store.Certificate{Version: "A"}, Cert: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.root.Raw}))}
	data, err := w.encode(b)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.DB.Exec("INSERT INTO credentials(name,provider,secret) VALUES('t','cloudflare',x'00')")
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.DB.Exec("INSERT INTO domains(name,credential_id,version,bundle,renew_at,acme_email) VALUES('example.org',1,'A',?,?,'test@example.org')", data, fallback(ca.root).Unix())
	if err != nil {
		t.Fatal(err)
	}
	check := func(want bool) {
		did, err := w.refreshNext(t.Context())
		if err != nil || did != want {
			t.Fatalf("did=%v err=%v want=%v", did, err, want)
		}
	}
	scheduled := func() time.Time {
		var ts int64
		if err := s.DB.QueryRow("SELECT renew_at FROM domains WHERE id=1").Scan(&ts); err != nil {
			t.Fatal(err)
		}
		return time.Unix(ts, 0)
	}
	check(true)
	first := scheduled()
	if first.Before(start) || first.After(end) {
		t.Fatalf("not in window: %v", first)
	}
	check(false)
	if polls != 1 {
		t.Fatalf("queried too early: %d", polls)
	}
	_, err = s.DB.Exec("UPDATE domains SET ari_checked=?", now.Add(-13*time.Hour).Unix())
	if err != nil {
		t.Fatal(err)
	}
	check(true)
	if !scheduled().Equal(first) || polls != 2 {
		t.Fatalf("unstable window: %s polls=%d", scheduled(), polls)
	}
	leaf := &x509.Certificate{NotBefore: now, NotAfter: now.Add(90 * 24 * time.Hour)}
	if !fallback(leaf).Equal(now.Add(60 * 24 * time.Hour)) {
		t.Fatal("wrong 90d renewal")
	}
	leaf.NotAfter = now.Add(6 * 24 * time.Hour)
	if !fallback(leaf).Equal(now.Add(3 * 24 * time.Hour)) {
		t.Fatal("wrong short-lived renewal")
	}
}
