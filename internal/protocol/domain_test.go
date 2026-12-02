package protocol

import "testing"

func TestNormalizeDomain(t *testing.T) {
	for _, s := range []string{"Example.COM.", " *.example.com ", "example.com"} {
		d, err := NormalizeDomain(s)
		if err != nil || d != "example.com" {
			t.Fatalf("%s => %s, %v", s, d, err)
		}
	}
	for _, s := range []string{"../a.test", "https://a.test", "*.a.*.test", "127.0.0.1", "example..test", "-bad.test", "test", "name.test/", "name.test\x00"} {
		if _, err := NormalizeDomain(s); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}
