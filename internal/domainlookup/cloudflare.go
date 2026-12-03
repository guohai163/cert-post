package domainlookup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const cloudflareAPI = "https://api.cloudflare.com/client/v4"

type cloudflareResponse[T any] struct {
	Success bool `json:"success"`
	Result  []T  `json:"result"`
	Page    struct {
		TotalPages int    `json:"total_pages"`
		Cursor     string `json:"cursor"`
	} `json:"result_info"`
}

type cloudflareZone struct {
	Name        string   `json:"name"`
	NameServers []string `json:"name_servers"`
	Account     struct {
		ID string `json:"id"`
	} `json:"account"`
}

type cloudflareRegistration struct {
	Name      string    `json:"domain_name"`
	ExpiresAt time.Time `json:"expires_at"`
}

// ListCloudflare lists the DNS zones visible to the token, optionally with registration details.
func ListCloudflare(ctx context.Context, client *http.Client, token string, includeRegistration bool) ([]Domain, error) {
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("missing Cloudflare API token")
	}
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	requests := *client
	requests.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	byName := make(map[string]*Domain)
	byAccount := make(map[string]map[string]*Domain)
	for page := 1; ; page++ {
		query := url.Values{"page": {strconv.Itoa(page)}, "per_page": {"50"}}
		response, err := getCloudflare[cloudflareZone](ctx, &requests, token, "/zones?"+query.Encode())
		if err != nil {
			return nil, err
		}
		for _, zone := range response.Result {
			name := cloudflareDomainName(zone.Name)
			if name == "" {
				return nil, errors.New("invalid Cloudflare zone name")
			}
			domain := byName[name]
			if domain == nil {
				domain = &Domain{Name: name}
				byName[name] = domain
			}
			if len(domain.NameServers) == 0 {
				domain.NameServers = zone.NameServers
			}
			if includeRegistration && zone.Account.ID != "" {
				accountZones := byAccount[zone.Account.ID]
				if accountZones == nil {
					accountZones = make(map[string]*Domain)
					byAccount[zone.Account.ID] = accountZones
				}
				accountZones[name] = domain
			}
		}
		if page >= response.Page.TotalPages {
			break
		}
	}
	for accountID, zones := range byAccount {
		addCloudflareRegistrations(ctx, &requests, token, accountID, zones)
	}
	domains := make([]Domain, 0, len(byName))
	for _, domain := range byName {
		domains = append(domains, *domain)
	}
	sort.Slice(domains, func(i, j int) bool { return domains[i].Name < domains[j].Name })
	return domains, nil
}

func addCloudflareRegistrations(ctx context.Context, client *http.Client, token, accountID string, zones map[string]*Domain) {
	path := "/accounts/" + url.PathEscape(accountID) + "/registrar/registrations"
	seenCursors := make(map[string]bool)
	cursor := ""
	for {
		query := url.Values{}
		if cursor != "" {
			query.Set("cursor", cursor)
		}
		requestPath := path
		if len(query) > 0 {
			requestPath += "?" + query.Encode()
		}
		response, err := getCloudflare[cloudflareRegistration](ctx, client, token, requestPath)
		if err != nil {
			// DNS zone visibility does not guarantee access to Registrar.
			return
		}
		for _, registration := range response.Result {
			domain := zones[cloudflareDomainName(registration.Name)]
			if domain == nil {
				continue
			}
			domain.Registrar = "Cloudflare"
			if !registration.ExpiresAt.IsZero() {
				domain.ExpiresAt = registration.ExpiresAt
			}
		}
		cursor = response.Page.Cursor
		if cursor == "" || seenCursors[cursor] {
			return
		}
		seenCursors[cursor] = true
	}
}

func cloudflareDomainName(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

func getCloudflare[T any](ctx context.Context, client *http.Client, token, path string) (cloudflareResponse[T], error) {
	var response cloudflareResponse[T]
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, cloudflareAPI+path, nil)
	if err != nil {
		return response, errors.New("could not build Cloudflare API request")
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept", "application/json")
	result, err := client.Do(request)
	if err != nil {
		return response, errors.New("could not connect to Cloudflare API")
	}
	defer result.Body.Close()
	if result.StatusCode/100 != 2 {
		return response, fmt.Errorf("Cloudflare API request failed (HTTP %d)", result.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(result.Body, 2<<20)).Decode(&response); err != nil {
		return response, errors.New("invalid Cloudflare API response")
	}
	if !response.Success || response.Result == nil {
		return response, errors.New("Cloudflare API did not return a successful list")
	}
	return response, nil
}
