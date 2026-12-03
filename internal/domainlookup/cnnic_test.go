package domainlookup

import (
	"errors"
	"testing"
	"time"
)

func TestParseCNNIC(t *testing.T) {
	raw := "Domain Name: EXAMPLE.CN\r\nRegistrant: Redacted\r\nSponsoring Registrar: 示例注册商\r\nExpiration Time: 2028-03-10 19:06:34\r\n"
	got, err := parseCNNIC("example.cn", []byte(raw))
	want := time.Date(2028, time.March, 10, 11, 6, 34, 0, time.UTC)
	if err != nil || got.Name != "example.cn" || got.Registrar != "示例注册商" || !got.ExpiresAt.Equal(want) {
		t.Fatalf("registration = %+v, error = %v, want expiration %v", got, err, want)
	}
	for _, body := range []string{
		"Domain Name: other.cn\nExpiration Time: 2028-03-10 19:06:34",
		"Domain Name: example.cn\nExpiration Time: invalid",
		"No matching domain",
	} {
		if _, err := parseCNNIC("example.cn", []byte(body)); !errors.Is(err, errCNNIC) {
			t.Fatal("expected invalid WHOIS record to be rejected")
		}
	}
}

func TestLookupCNNICRejectsInvalidNames(t *testing.T) {
	for _, name := range []string{"example.com", "example.cn\r\nother.cn", "example.cn\r\n", "*.example.cn"} {
		if _, err := LookupCNNIC(t.Context(), name); !errors.Is(err, errCNNIC) {
			t.Fatalf("expected invalid name %q to be rejected", name)
		}
	}
}
