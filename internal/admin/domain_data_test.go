package admin

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDomainDataUsesCredentialInventory(t *testing.T) {
	_, browser := setup(t)
	const token = "test-inventory-token"
	const inventoryPath = "/credentials/domains?id=1"
	const namesPath = inventoryPath + "&names=1"
	const expirationPath = "/domains/expiration?id=1"
	responses := map[string]string{
		"/client/v4/zones": `{"success":true,"result":[{"name":"example.com","name_servers":["ns.example.net"],"account":{"id":"test-account"}},{"name":"elsewhere.net","account":{"id":"test-account"}}]}`,
		"/client/v4/accounts/test-account/registrar/registrations": `{"success":true,"result":[{"domain_name":"example.com","expires_at":"2099-01-02T17:30:00Z"}]}`,
	}
	var registrarRequests atomic.Int32
	browser.h.(*server).domainLookup.client.Transport = lookupTransport(func(request *http.Request) (*http.Response, error) {
		if strings.Contains(request.URL.Path, "/registrar/") {
			registrarRequests.Add(1)
		}
		body, knownPath := responses[request.URL.Path]
		if !knownPath || request.Method != http.MethodGet || request.URL.Host != "api.cloudflare.com" || request.Header.Get("Authorization") != "Bearer "+token {
			return nil, errors.New("unexpected domain provider request")
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	for _, path := range []string{inventoryPath, namesPath, expirationPath} {
		browser.request(http.MethodGet, path, nil, http.StatusSeeOther)
		if browser.location != "/login" {
			t.Fatalf("unauthenticated %s redirected to %s", path, browser.location)
		}
	}
	browser.authenticate()
	browser.post("/credentials/save", url.Values{"name": {"test"}, "provider": {"cloudflare"}, "token": {token}}, http.StatusSeeOther)
	browser.post("/domains/save", url.Values{"name": {"app.example.com"}, "credential_id": {"1"}, "acme_email": {"ops@example.com"}}, http.StatusSeeOther)
	for _, path := range []string{inventoryPath, namesPath, expirationPath} {
		browser.request(http.MethodPost, path, nil, http.StatusMethodNotAllowed)
	}

	var names struct {
		Domains []string `json:"domains"`
	}
	body := browser.request(http.MethodGet, namesPath, nil, http.StatusOK)
	if err := json.Unmarshal([]byte(body), &names); err != nil {
		t.Fatal(err)
	}
	if want := []string{"elsewhere.net", "example.com"}; !reflect.DeepEqual(names.Domains, want) {
		t.Fatalf("domain names = %v, want %v", names.Domains, want)
	}
	if got := registrarRequests.Load(); got != 0 {
		t.Fatalf("listing domain names made %d registrar requests", got)
	}

	var inventory struct {
		Domains []dnsDomainInfo `json:"domains"`
	}
	body = browser.request(http.MethodGet, inventoryPath, nil, http.StatusOK)
	if err := json.Unmarshal([]byte(body), &inventory); err != nil {
		t.Fatal(err)
	}
	const expectedDate = "2099-01-03 01:30"
	want := []dnsDomainInfo{
		{Name: "elsewhere.net", Expiration: registrationExpiration{Status: "unknown"}},
		{Name: "example.com", NameServers: []string{"ns.example.net"}, Registrar: "Cloudflare", Expiration: registrationExpiration{Date: expectedDate, Status: "normal"}},
	}
	if len(inventory.Domains) != len(want) {
		t.Fatalf("got %d domains, want %d", len(inventory.Domains), len(want))
	}
	for i, domain := range inventory.Domains {
		if !reflect.DeepEqual(domain, want[i]) {
			t.Errorf("domain %d = %+v, want %+v", i, domain, want[i])
		}
	}

	var expiration registrationExpiration
	body = browser.request(http.MethodGet, expirationPath, nil, http.StatusOK)
	if err := json.Unmarshal([]byte(body), &expiration); err != nil {
		t.Fatal(err)
	}
	if expiration != (registrationExpiration{Date: expectedDate, Status: "normal"}) {
		t.Fatalf("managed subdomain returned %+v, want the registration expiry of example.com", expiration)
	}
}

func TestCredentialDomainInventoryFailureDoesNotReturnEmptyList(t *testing.T) {
	_, browser := setup(t)
	const token = "denied-inventory-token"
	browser.h.(*server).domainLookup.client.Transport = lookupTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusForbidden, Body: io.NopCloser(strings.NewReader(token))}, nil
	})
	browser.authenticate()
	browser.post("/credentials/save", url.Values{"name": {"test"}, "provider": {"cloudflare"}, "token": {token}}, http.StatusSeeOther)
	body := browser.request(http.MethodGet, "/credentials/domains?id=1", nil, http.StatusBadGateway)
	if strings.Contains(body, `"domains"`) || strings.Contains(body, token) {
		t.Fatal("failed lookup returned domain data or a credential")
	}
}

func TestCredentialDomainDetailsLimitPublicRDAPToVisibleDomains(t *testing.T) {
	_, browser := setup(t)
	const token = "test-rdap-credential-token"
	const inventoryPath = "/credentials/domains?id=1"
	var publicRequests atomic.Int32
	browser.h.(*server).domainLookup.client.Transport = lookupTransport(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host != "api.cloudflare.com" {
			publicRequests.Add(1)
			if request.Header.Get("Authorization") != "" || request.Header.Get("Cookie") != "" {
				return nil, errors.New("public RDAP request included credentials")
			}
		}
		var body string
		switch request.URL.Host + request.URL.Path {
		case "api.cloudflare.com/client/v4/zones":
			body = `{"success":true,"result":[{"name":"example.org","name_servers":["ns.example.net"],"account":{"id":"test-account"}}]}`
		case "api.cloudflare.com/client/v4/accounts/test-account/registrar/registrations":
			return &http.Response{StatusCode: http.StatusForbidden, Body: io.NopCloser(strings.NewReader(`{"success":false}`))}, nil
		case "data.iana.org/rdap/dns.json":
			body = `{"services":[[["org"],["https://rdap.example.test/registry/"]]]}`
		case "rdap.example.test/registry/domain/example.org":
			body = `{"ldhName":"EXAMPLE.ORG","events":[{"eventAction":"expiration","eventDate":"2099-01-02T17:30:00Z"}],"entities":[{"roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text","Example Registrar"]]]}]}`
		default:
			return nil, errors.New("unexpected domain provider request")
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	browser.authenticate()
	browser.post("/credentials/save", url.Values{"name": {"test"}, "provider": {"cloudflare"}, "token": {token}}, http.StatusSeeOther)

	var inventory struct {
		Domains []dnsDomainInfo `json:"domains"`
	}
	body := browser.request(http.MethodGet, inventoryPath, nil, http.StatusOK)
	if err := json.Unmarshal([]byte(body), &inventory); err != nil {
		t.Fatal(err)
	}
	want := dnsDomainInfo{Name: "example.org", NameServers: []string{"ns.example.net"}, Expiration: registrationExpiration{Status: "unknown"}}
	if len(inventory.Domains) != 1 || !reflect.DeepEqual(inventory.Domains[0], want) {
		t.Fatalf("inventory = %+v, want only %+v", inventory.Domains, want)
	}
	browser.request(http.MethodGet, inventoryPath+"&domain=unrelated.org", nil, http.StatusNotFound)
	if got := publicRequests.Load(); got != 0 {
		t.Fatalf("made %d public requests before requesting a visible domain", got)
	}

	var details dnsDomainInfo
	body = browser.request(http.MethodGet, inventoryPath+"&domain=example.org", nil, http.StatusOK)
	if err := json.Unmarshal([]byte(body), &details); err != nil {
		t.Fatal(err)
	}
	want.Registrar = "Example Registrar"
	want.Expiration = registrationExpiration{Date: "2099-01-03 01:30", Status: "normal", Source: "registry"}
	if !reflect.DeepEqual(details, want) {
		t.Errorf("details = %+v, want %+v", details, want)
	}
	if got := publicRequests.Load(); got != 2 {
		t.Errorf("made %d public requests, want 2 for IANA discovery and RDAP lookup", got)
	}
}

func TestManagedDomainExpirationFallsBackToPublicRDAP(t *testing.T) {
	_, browser := setup(t)
	const token = "test-rdap-fallback-token"
	browser.h.(*server).domainLookup.client.Transport = lookupTransport(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host != "api.cloudflare.com" && (request.Header.Get("Authorization") != "" || request.Header.Get("Cookie") != "") {
			return nil, errors.New("credentials were sent to the public RDAP service")
		}
		var body string
		switch request.URL.Host + request.URL.Path {
		case "api.cloudflare.com/client/v4/zones":
			body = `{"success":true,"result":[{"name":"example.co.uk","account":{"id":"test-account"}}]}`
		case "api.cloudflare.com/client/v4/accounts/test-account/registrar/registrations":
			body = `{"success":true,"result":[]}`
		case "data.iana.org/rdap/dns.json":
			body = `{"services":[[["uk"],["https://rdap.example.test/registry/"]]]}`
		case "rdap.example.test/registry/domain/example.co.uk":
			body = `{"ldhName":"EXAMPLE.CO.UK","events":[{"eventAction":"expiration","eventDate":"2099-11-03T02:15:00Z"},{"eventAction":"registrar expiration","eventDate":"2098-11-03T02:15:00Z"}]}`
		default:
			return nil, errors.New("unexpected domain provider request")
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	browser.authenticate()
	browser.post("/credentials/save", url.Values{"name": {"test"}, "provider": {"cloudflare"}, "token": {token}}, http.StatusSeeOther)
	browser.post("/domains/save", url.Values{"name": {"app.example.co.uk"}, "credential_id": {"1"}, "acme_email": {"ops@example.co.uk"}}, http.StatusSeeOther)
	body := browser.request(http.MethodGet, "/domains/expiration?id=1", nil, http.StatusOK)
	var expiration registrationExpiration
	if err := json.Unmarshal([]byte(body), &expiration); err != nil {
		t.Fatal(err)
	}
	want := registrationExpiration{Date: "2098-11-03 10:15", Status: "normal"}
	if expiration != want {
		t.Errorf("expiration = %+v, want %+v", expiration, want)
	}
}

func TestExpirationViewCalendarThresholds(t *testing.T) {
	now := time.Date(2026, time.August, 31, 0, 30, 0, 0, panelTimeZone)
	oneMonth := time.Date(2026, time.September, 30, 0, 30, 0, 0, panelTimeZone)
	sixMonths := time.Date(2027, time.February, 28, 0, 30, 0, 0, panelTimeZone)
	for _, test := range []struct {
		name, status string
		expiry       time.Time
	}{
		{name: "unknown", status: "unknown"},
		{name: "expiry instant", expiry: now, status: "expired"},
		{name: "less than one month", expiry: oneMonth.Add(-time.Second), status: "soon"},
		{name: "exactly one month", expiry: oneMonth, status: "upcoming"},
		{name: "less than six months", expiry: sixMonths.Add(-time.Second), status: "upcoming"},
		{name: "exactly six months", expiry: sixMonths, status: "normal"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := expirationView(test.expiry, now.UTC()); got.Status != test.status {
				t.Errorf("status = %q, want %q", got.Status, test.status)
			}
		})
	}
}
