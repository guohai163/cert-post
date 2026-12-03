package domainlookup

import (
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestListAliyunPaginatesDNSAndRegistrationDomains(t *testing.T) {
	responses := map[string]string{
		"DescribeDomains/1": `{"TotalCount":3,"PageSize":2,"Domains":{"Domain":[{"DomainName":"external.test"},{"DomainName":"ABC.test.","DnsServers":{"DnsServer":["ns1.example.test","ns2.example.test"]}}]}}`,
		"DescribeDomains/2": `{"TotalCount":3,"PageSize":1,"Domains":{"Domain":[{"DomainName":"例子.test","PunyCode":"xn--fsqu00a.test"}]}}`,
		"QueryDomainList/1": `{"NextPage":true,"TotalPageNum":2,"Data":{"Domain":[{"DomainName":"hidden.test","ExpirationDateLong":1893456000000},{"DomainName":"abc.test","Registrar":"Example Registrar","ExpirationDateLong":1893456000000}]}}`,
		"QueryDomainList/2": `{"NextPage":false,"TotalPageNum":2,"Data":{"Domain":[{"DomainName":"例子.test","ExpirationDateLong":1893456000000}]}}`,
	}
	client := aliyunTestClient(t, func(action string, r *http.Request) (int, string) {
		page := r.URL.Query().Get("PageNum")
		if action == "DescribeDomains" {
			page = r.URL.Query().Get("PageNumber")
		}
		request := action + "/" + page
		response, ok := responses[request]
		if !ok {
			t.Fatalf("unexpected Alibaba Cloud request %s", request)
		}
		delete(responses, request)
		return http.StatusOK, response
	})

	got, err := ListAliyun(t.Context(), client, "test-key", "test-secret", true)
	if err != nil {
		t.Fatal(err)
	}
	expiry := time.Date(2030, time.January, 1, 0, 0, 0, 0, time.UTC)
	want := []Domain{
		{Name: "abc.test", Registrar: "Example Registrar", ExpiresAt: expiry, NameServers: []string{"ns1.example.test", "ns2.example.test"}},
		{Name: "external.test"},
		{Name: "xn--fsqu00a.test", Registrar: "Alibaba Cloud", ExpiresAt: expiry},
	}
	if !reflect.DeepEqual(got, want) || len(responses) != 0 {
		t.Fatalf("domains = %v, want %v, unrequested pages = %d", got, want, len(responses))
	}
}

func TestListAliyunKeepsInventoryWithoutRegistrarPermission(t *testing.T) {
	client := aliyunTestClient(t, func(action string, _ *http.Request) (int, string) {
		if action == "DescribeDomains" {
			return http.StatusOK, `{"TotalCount":1,"Domains":{"Domain":[{"DomainName":"example.test","AliDomain":true}]}}`
		}
		return http.StatusForbidden, `{"Code":"Forbidden","Message":"test-secret"}`
	})
	got, err := ListAliyun(t.Context(), client, "test-key", "test-secret", true)
	want := []Domain{{Name: "example.test", Registrar: "Alibaba Cloud"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("domains = %v, error = %v, want %v", got, err, want)
	}
}

func TestLookupAliyunRequiresExactMatchAndNoDNSPermission(t *testing.T) {
	client := aliyunTestClient(t, func(action string, r *http.Request) (int, string) {
		if action != "QueryDomainList" || r.URL.Query().Get("DomainName") != "example.test" {
			t.Fatalf("unexpected single-domain lookup %s %s", action, r.URL.Query().Get("DomainName"))
		}
		return http.StatusOK, `{"TotalPageNum":1,"Data":{"Domain":[{"DomainName":"other-example.test","ExpirationDateLong":1900000000000},{"DomainName":"example.test","ExpirationDateLong":1893456000000}]}}`
	})
	got, err := LookupAliyun(t.Context(), client, "test-key", "test-secret", "EXAMPLE.test")
	if err != nil || got.Name != "example.test" || got.ExpiresAt.UnixMilli() != 1893456000000 {
		t.Fatalf("registration = %v, error = %v", got, err)
	}
}

func aliyunTestClient(t *testing.T, response func(string, *http.Request) (int, string)) *http.Client {
	t.Helper()
	return &http.Client{Transport: aliyunTestTransport(func(r *http.Request) (*http.Response, error) {
		var action, auth string
		for name, values := range r.Header {
			switch strings.ToLower(name) {
			case "x-acs-action":
				action = values[0]
			case "authorization":
				auth = values[0]
			}
		}
		if action == "" || !strings.Contains(auth, "Credential=test-key,") || r.Method != http.MethodPost {
			t.Fatal("expected a signed Alibaba Cloud OpenAPI request")
		}
		wantHost := "alidns.aliyuncs.com"
		if action == "QueryDomainList" {
			wantHost = "domain.aliyuncs.com"
		}
		if r.URL.Host != wantHost {
			t.Fatalf("Alibaba Cloud endpoint = %q, want %q", r.URL.Host, wantHost)
		}
		status, body := response(action, r)
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
}

type aliyunTestTransport func(*http.Request) (*http.Response, error)

func (f aliyunTestTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}
