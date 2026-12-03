package domainlookup

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

var errRDAPNotFound = errors.New("RDAP record not found")

// RegistrationName finds the registry-level domain, including country-code suffixes.
func RegistrationName(name string) string {
	suffix, icann := publicsuffix.PublicSuffix(name)
	for !icann {
		_, parent, found := strings.Cut(suffix, ".")
		if !found {
			break
		}
		suffix, icann = publicsuffix.PublicSuffix(parent)
	}
	prefix := strings.TrimSuffix(name, "."+suffix)
	if prefix == name {
		return name
	}
	return prefix[strings.LastIndex(prefix, ".")+1:] + "." + suffix
}

// RDAPServices loads the authoritative bootstrap directory published by IANA.
func RDAPServices(ctx context.Context, client *http.Client) (map[string]string, error) {
	var directory struct {
		Services [][2][]string `json:"services"`
	}
	if err := readRDAP(ctx, client, "https://data.iana.org/rdap/dns.json", &directory); err != nil {
		return nil, err
	}
	result := make(map[string]string)
	for _, entry := range directory.Services {
		for _, base := range entry[1] {
			u, err := url.Parse(base)
			if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
				continue
			}
			for _, suffix := range entry[0] {
				result[suffix] = base
			}
			break
		}
	}
	return result, nil
}

func LookupRDAP(ctx context.Context, client *http.Client, base, name string) (Domain, error) {
	var registration struct {
		Name     string   `json:"ldhName"`
		Status   []string `json:"status"`
		Entities []struct {
			Roles []string          `json:"roles"`
			VCard []json.RawMessage `json:"vcardArray"`
		} `json:"entities"`
		Events []struct {
			Action string `json:"eventAction"`
			Date   string `json:"eventDate"`
		}
	}
	if err := readRDAP(ctx, client, strings.TrimRight(base, "/")+"/domain/"+url.PathEscape(name), &registration); err != nil {
		if errors.Is(err, errRDAPNotFound) {
			return Domain{}, nil
		}
		return Domain{}, err
	}
	if !strings.EqualFold(name, registration.Name) {
		return Domain{}, errors.New("RDAP response is for a different domain")
	}
	domain := Domain{Name: name}
	for _, entity := range registration.Entities {
		if slices.Contains(entity.Roles, "registrar") {
			if registrar := rdapContactName(entity.VCard); registrar != "" {
				domain.Registrar = registrar
				break
			}
		}
	}
	var registrarExpiry, registryExpiry time.Time
	for _, event := range registration.Events {
		date, err := time.Parse(time.RFC3339Nano, event.Date)
		if err != nil {
			continue
		}
		switch event.Action {
		case "registrar expiration":
			registrarExpiry = date
		case "expiration":
			registryExpiry = date
		}
	}
	domain.ExpiresAt = registrarExpiry
	// An automatic registry extension can hide an expiration at the registrar.
	if registrarExpiry.IsZero() && !registryExpiry.IsZero() && !slices.Contains(registration.Status, "auto renew period") {
		domain.ExpiresAt = registryExpiry
		domain.RegistryExpiry = true
	}
	return domain, nil
}

func rdapContactName(vcard []json.RawMessage) string {
	if len(vcard) != 2 {
		return ""
	}
	var fields [][]json.RawMessage
	if err := json.Unmarshal(vcard[1], &fields); err != nil {
		return ""
	}
	for _, field := range fields {
		if len(field) != 4 || string(field[0]) != `"fn"` {
			continue
		}
		var name string
		if json.Unmarshal(field[3], &name) == nil && strings.TrimSpace(name) != "" {
			return strings.TrimSpace(name)
		}
	}
	return ""
}

func readRDAP(ctx context.Context, client *http.Client, address string, value any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	request.Header.Set("Accept", "application/rdap+json, application/json")
	request.Header.Set("User-Agent", "CertPost (https://github.com/guohai163/cert-post)")
	transport := *client
	transport.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := transport.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return errRDAPNotFound
	}
	if response.StatusCode != http.StatusOK {
		return errors.New("RDAP lookup failed")
	}
	return json.NewDecoder(io.LimitReader(response.Body, 2<<20)).Decode(value)
}
