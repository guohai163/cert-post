package store

import (
	"bytes"
	"path/filepath"
	"testing"
	"time"
)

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
