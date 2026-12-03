package domainlookup

import (
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

type cloudflareTestTransport func(*http.Request) (*http.Response, error)

func (f cloudflareTestTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func TestListCloudflarePaginatesAndKeepsZonesWithoutRegistrarAccess(t *testing.T) {
	const token = "cloudflare-test-token"
	responses := map[string]string{
		"/zones?page=1&per_page=50":                                    `{"success":true,"result":[{"name":"registered.test","name_servers":["alice.ns.cloudflare.com","bob.ns.cloudflare.com"],"account":{"id":"one"}},{"name":"external.test","name_servers":["eva.ns.cloudflare.com"],"account":{"id":"two"}}],"result_info":{"total_pages":2}}`,
		"/zones?page=2&per_page=50":                                    `{"success":true,"result":[{"name":"PENDING.test.","account":{"id":"one"}},{"name":"Registered.test","account":{"id":"one"}}],"result_info":{"total_pages":2}}`,
		"/accounts/one/registrar/registrations":                        `{"success":true,"result":[{"domain_name":"pending.test","expires_at":null},{"domain_name":"external.test","expires_at":"2028-02-01T00:00:00Z"},{"domain_name":"hidden.test","expires_at":"2028-02-01T00:00:00Z"}],"result_info":{"cursor":"more+items="}}`,
		"/accounts/one/registrar/registrations?cursor=more%2Bitems%3D": `{"success":true,"result":[{"domain_name":"registered.test","expires_at":"2028-02-01T00:00:00Z"}],"result_info":{"cursor":""}}`,
	}
	client := &http.Client{Transport: cloudflareTestTransport(func(request *http.Request) (*http.Response, error) {
		if request.Method != http.MethodGet || request.URL.Host != "api.cloudflare.com" || request.Header.Get("Authorization") != "Bearer "+token {
			t.Fatal("unexpected Cloudflare request")
		}
		path := strings.TrimPrefix(request.URL.RequestURI(), "/client/v4")
		if path == "/accounts/two/registrar/registrations" {
			return &http.Response{StatusCode: http.StatusForbidden, Body: io.NopCloser(strings.NewReader(`{"success":false}`))}, nil
		}
		body, ok := responses[path]
		if !ok {
			t.Fatalf("unexpected Cloudflare path %s", path)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	domains, err := ListCloudflare(t.Context(), client, token, true)
	if err != nil {
		t.Fatal(err)
	}
	want := []Domain{
		{Name: "external.test", NameServers: []string{"eva.ns.cloudflare.com"}},
		{Name: "pending.test", Registrar: "Cloudflare"},
		{Name: "registered.test", Registrar: "Cloudflare", ExpiresAt: time.Date(2028, time.February, 1, 0, 0, 0, 0, time.UTC), NameServers: []string{"alice.ns.cloudflare.com", "bob.ns.cloudflare.com"}},
	}
	if len(domains) != len(want) {
		t.Fatalf("domains = %v, want %v", domains, want)
	}
	for i, expected := range want {
		got := domains[i]
		if got.Name != expected.Name || got.Registrar != expected.Registrar || !got.ExpiresAt.Equal(expected.ExpiresAt) || !slices.Equal(got.NameServers, expected.NameServers) {
			t.Errorf("domain %d = %+v, want %+v", i, got, expected)
		}
	}
}

func TestListCloudflareRedactsTransportError(t *testing.T) {
	const token = "sensitive-token-value"
	client := &http.Client{Transport: cloudflareTestTransport(func(*http.Request) (*http.Response, error) {
		return nil, errors.New(token)
	})}
	_, err := ListCloudflare(t.Context(), client, token, true)
	if err == nil || strings.Contains(err.Error(), token) {
		t.Fatal("expected an error without the supplied credential")
	}
}
