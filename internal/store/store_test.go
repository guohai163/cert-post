package store

import (
	"bytes"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMigrateDNSProviders(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(strings.Replace(schema, ",'dnspod'", "", 1)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO credentials(id,name,provider,secret) VALUES
		(3,'existing','alidns',x'0102'), (12,'deleted','cloudflare',x'00');
		INSERT INTO domains(id,name,credential_id) VALUES(1,'example.org',3);
		DELETE FROM credentials WHERE id=12;`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	for expected := int64(13); expected <= 14; expected++ {
		s, err := New(path, bytes.Repeat([]byte{42}, 32))
		if err != nil {
			t.Fatal(err)
		}
		defer s.DB.Close()
		var provider string
		var secret []byte
		if err := s.DB.QueryRow(`SELECT c.provider,c.secret FROM domains d JOIN credentials c ON d.credential_id=c.id WHERE d.id=1`).Scan(&provider, &secret); err != nil || provider != "alidns" || !bytes.Equal(secret, []byte{1, 2}) {
			t.Fatalf("existing credential or domain association changed: %q %x %v", provider, secret, err)
		}
		var id int64
		if err := s.DB.QueryRow(`INSERT INTO credentials(name,provider,secret) VALUES (?,'dnspod',x'03') RETURNING id`, t.Name()).Scan(&id); err != nil || id != expected {
			t.Fatalf("insert DNSPod credential: id=%d, want %d, error=%v", id, expected, err)
		}
		if _, err := s.DB.Exec("DELETE FROM credentials WHERE id=3"); err == nil {
			t.Fatal("foreign keys were disabled after migration")
		}
		if _, err := s.DB.Exec("DELETE FROM credentials WHERE id=?", id); err != nil {
			t.Fatal(err)
		}
		if err := s.DB.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestMigrateClientActivity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(schema); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DROP TABLE client_heartbeat_events;
		INSERT INTO clients(name,token_hash,expires_at) VALUES('host',x'01',2000);
		UPDATE client_heartbeats SET monitored_since=200,last_seen_at=201 WHERE client_id=1;
		INSERT INTO audit_events(at,source,actor,action,target,version,ip,result) VALUES
		 (200,'client','host','certificates.download','old.example','','192.0.2.10','success'),
		 (200,'admin','','clients.save','host','','','success'),
		 (202,'client','host','certificates.download','new.example','version','192.0.2.20','success')`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		s, err := New(path, bytes.Repeat([]byte{42}, 32))
		if err != nil {
			t.Fatal(err)
		}
		defer s.DB.Close()
		var oldOwner sql.NullInt64
		var newOwner, heartbeat, count int64
		var latestIP, heartbeatIP string
		if err := s.DB.QueryRow(`SELECT (SELECT client_id FROM audit_events WHERE id=1),
			(SELECT client_id FROM audit_events WHERE id=3), last_request_ip,
			(SELECT at FROM client_heartbeat_events), (SELECT ip FROM client_heartbeat_events),
			(SELECT COUNT(*) FROM client_heartbeat_events) FROM clients WHERE id=1`).Scan(
			&oldOwner, &newOwner, &latestIP, &heartbeat, &heartbeatIP, &count); err != nil {
			t.Fatal(err)
		}
		if oldOwner.Valid || newOwner != 1 || latestIP != "192.0.2.20" || heartbeat != 201 || heartbeatIP != "" || count != 1 {
			t.Fatalf("unexpected migrated activity: old owner %v, new owner %d, latest IP %q, heartbeat %d / %q, count %d", oldOwner, newOwner, latestIP, heartbeat, heartbeatIP, count)
		}
	}
}

func TestPersistAndAuthenticateSecrets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data.db")
	key := bytes.Repeat([]byte{42}, 32)
	s, err := New(path, key)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.Seal([]byte("dns-secret"))
	if err != nil {
		t.Fatal(err)
	}
	c, _ := s.Seal([]byte("dns-secret"))
	if bytes.Equal(b, c) || bytes.Contains(b, []byte("dns-secret")) {
		t.Fatal("nonce or encryption failure")
	}
	if err = s.DB.Close(); err != nil {
		t.Fatal(err)
	}
	if other, err := New(path, bytes.Repeat([]byte{1}, 32)); err == nil {
		other.DB.Close()
		t.Fatal("wrong master key accepted")
	}
	s, err = New(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer s.DB.Close()
	data, err := s.Open(b)
	if err != nil || string(data) != "dns-secret" {
		t.Fatal("decrypt after reopen failed", err)
	}
	b[len(b)-1] ^= 1
	if _, err = s.Open(b); err == nil {
		t.Fatal("tamper went undetected")
	}
	for _, bad := range [][]byte{nil, {0}} {
		if _, err = s.Open(bad); err == nil {
			t.Fatal("truncated value accepted")
		}
	}
}

func TestTokenExpiry(t *testing.T) {
	now := time.Date(2024, time.August, 31, 12, 0, 0, 0, time.UTC)
	for months, expected := range map[int]string{3: "2024-11-30", 6: "2025-02-28", 9: "2025-05-31", 12: "2025-08-31"} {
		got, err := Expiry(now, months)
		if err != nil || got.Format("2006-01-02") != expected {
			t.Fatal(months, got, err)
		}
	}
	if _, err := Expiry(now, 4); err == nil {
		t.Fatal("unexpected duration accepted")
	}
	a, err := NewToken()
	if err != nil || len(a) != 64 || len(TokenHash(a)) != 32 {
		t.Fatal("invalid token")
	}
}
