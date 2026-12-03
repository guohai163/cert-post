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

func RDAPExpiration(ctx context.Context, client *http.Client, base, name string) (time.Time, error) {
	var registration struct {
		Name   string   `json:"ldhName"`
		Status []string `json:"status"`
		Events []struct {
			Action string    `json:"eventAction"`
			Date   time.Time `json:"eventDate"`
		}
	}
	if err := readRDAP(ctx, client, strings.TrimRight(base, "/")+"/domain/"+url.PathEscape(name), &registration); err != nil {
		return time.Time{}, err
	}
	if !strings.EqualFold(name, registration.Name) {
		return time.Time{}, errors.New("RDAP response is for a different domain")
	}
	var expiry time.Time
	for _, event := range registration.Events {
		if event.Action == "registrar expiration" && !event.Date.IsZero() {
			return event.Date, nil
		}
		if event.Action == "expiration" {
			expiry = event.Date
		}
	}
	// An automatic registry extension can hide an expiration at the registrar.
	if slices.Contains(registration.Status, "auto renew period") {
		return time.Time{}, nil
	}
	return expiry, nil
}

func readRDAP(ctx context.Context, client *http.Client, address string, value any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	request.Header.Set("Accept", "application/rdap+json, application/json")
	transport := *client
	transport.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := transport.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return errors.New("RDAP lookup failed")
	}
	return json.NewDecoder(io.LimitReader(response.Body, 2<<20)).Decode(value)
}
