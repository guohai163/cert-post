package requestip

import (
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestTrustedProxyChain(t *testing.T) {
	trusted := Proxies{netip.MustParsePrefix("10.0.0.2/32"), netip.MustParsePrefix("172.70.123.85/32")}
	for _, tt := range []struct {
		name, peer, real, want string
		forwarded              []string
	}{
		{"direct", "198.51.100.5:1234", "203.0.113.4", "198.51.100.5", []string{"203.0.113.4"}},
		{"trusted edge", "10.0.0.2:1234", "172.70.123.85", "2001:db8::4", []string{"198.51.100.2, 2001:db8::4", "172.70.123.85"}},
		{"untrusted hop", "10.0.0.2:1234", "", "198.51.100.5", []string{"203.0.113.4, 198.51.100.5"}},
		{"no fallback from invalid chain", "10.0.0.2:1234", "203.0.113.4", "10.0.0.2", []string{"invalid"}},
		{"no fallback from empty chain", "10.0.0.2:1234", "203.0.113.4", "10.0.0.2", []string{""}},
		{"real IP fallback", "[::ffff:10.0.0.2]:1234", "203.0.113.4", "203.0.113.4", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = tt.peer
			r.Header.Set("X-Real-IP", tt.real)
			for _, value := range tt.forwarded {
				r.Header.Add("X-Forwarded-For", value)
			}
			if got := trusted.IP(r); got != tt.want {
				t.Fatalf("source IP = %q, want %q", got, tt.want)
			}
		})
	}
}
