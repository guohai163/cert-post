package admin

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"certpanel/internal/domainlookup"
	"certpanel/internal/store"
)

type domainLookups struct {
	client             http.Client
	inventory          lookupCache[inventoryKey, []domainlookup.Domain]
	registry           lookupCache[string, map[string]string]
	publicRegistration lookupCache[string, domainlookup.Domain]
}

type inventoryKey struct {
	credentialHash      [32]byte
	includeRegistration bool
}

type lookupCache[K comparable, V any] struct {
	mu        sync.Mutex
	entries   map[K]*lookupEntry[V]
	nextSweep time.Time
}

type lookupEntry[V any] struct {
	ready chan struct{}
	until time.Time
	value V
	err   error
}

// Coalesce lookups shared by multiple rows or browser requests.
func (c *lookupCache[K, V]) get(ctx context.Context, key K, ttl time.Duration, load func(context.Context) (V, error)) (V, error) {
	c.mu.Lock()
	now := time.Now()
	if c.entries == nil {
		c.entries = make(map[K]*lookupEntry[V])
	}
	if !now.Before(c.nextSweep) {
		for candidate, entry := range c.entries {
			if !entry.until.IsZero() && !now.Before(entry.until) {
				delete(c.entries, candidate)
			}
		}
		c.nextSweep = now.Add(time.Minute)
	}
	entry := c.entries[key]
	if entry == nil || (!entry.until.IsZero() && !now.Before(entry.until)) {
		entry = &lookupEntry[V]{ready: make(chan struct{})}
		c.entries[key] = entry
		go func() {
			lookup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 12*time.Second)
			defer cancel()
			value, err := load(lookup)
			lifetime := ttl
			if err != nil {
				lifetime = 30 * time.Second
			}
			c.mu.Lock()
			entry.value, entry.err, entry.until = value, err, time.Now().Add(lifetime)
			close(entry.ready)
			c.mu.Unlock()
		}()
	}
	c.mu.Unlock()

	select {
	case <-ctx.Done():
		var empty V
		return empty, ctx.Err()
	case <-entry.ready:
		return entry.value, entry.err
	}
}

type registrationExpiration struct {
	Date   string `json:"date"`
	Status string `json:"status"`
	Source string `json:"source,omitempty"`
}

func registrationExpiryView(domain domainlookup.Domain, now time.Time) registrationExpiration {
	expiration := expirationView(domain.ExpiresAt, now)
	if domain.RegistryExpiry && !domain.ExpiresAt.IsZero() {
		expiration.Source = "registry"
	}
	return expiration
}

func expirationView(expiry, now time.Time) registrationExpiration {
	if expiry.IsZero() {
		return registrationExpiration{Status: "unknown"}
	}
	now = now.In(panelTimeZone)
	status := "normal"
	switch {
	case !expiry.After(now):
		status = "expired"
	case expiry.Before(monthsAfter(now, 1)):
		status = "soon"
	case expiry.Before(monthsAfter(now, 6)):
		status = "upcoming"
	}
	return registrationExpiration{Date: formatDate(expiry.Unix()), Status: status}
}

func monthsAfter(now time.Time, months int) time.Time {
	month := time.Date(now.Year(), now.Month()+time.Month(months), 1, now.Hour(), now.Minute(), now.Second(), now.Nanosecond(), now.Location())
	lastDay := month.AddDate(0, 1, -1).Day()
	return month.AddDate(0, 0, min(now.Day(), lastDay)-1)
}

type dnsDomainInfo struct {
	Name        string                 `json:"name"`
	NameServers []string               `json:"nameServers,omitempty"`
	Registrar   string                 `json:"registrar"`
	Expiration  registrationExpiration `json:"expiration"`
}

func domainInfo(item domainlookup.Domain, now time.Time) dnsDomainInfo {
	return dnsDomainInfo{
		Name: item.Name, NameServers: item.NameServers, Registrar: item.Registrar,
		Expiration: registrationExpiryView(item, now),
	}
}

func (s *server) lookupDomainData(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	id, err := idParam(query, "id")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	inventory := r.URL.Path == "/credentials/domains"
	namesOnly := inventory && query.Get("names") == "1"
	var provider, name string
	var sealed []byte
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	if inventory {
		err = s.store.DB.QueryRowContext(ctx, "SELECT provider, secret FROM credentials WHERE id=?", id).Scan(&provider, &sealed)
	} else {
		err = s.store.DB.QueryRowContext(ctx, "SELECT d.name, c.provider, c.secret FROM domains d JOIN credentials c ON c.id=d.credential_id WHERE d.id=?", id).Scan(&name, &provider, &sealed)
	}
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	domains, err := s.lookupInventory(ctx, provider, sealed, !namesOnly)
	if inventory {
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		if namesOnly {
			names := make([]string, 0, len(domains))
			for _, item := range domains {
				names = append(names, item.Name)
			}
			writeDomainJSON(w, struct {
				Domains []string `json:"domains"`
			}{names})
			return
		}
		if query.Has("domain") {
			name := query.Get("domain")
			for _, item := range domains {
				if item.Name != name {
					continue
				}
				if item.ExpiresAt.IsZero() || item.Registrar == "" {
					supplement, lookupErr := s.lookupPublicRegistration(ctx, domainlookup.RegistrationName(item.Name))
					if lookupErr != nil {
						w.WriteHeader(http.StatusBadGateway)
						return
					}
					if item.ExpiresAt.IsZero() {
						item.ExpiresAt = supplement.ExpiresAt
						item.RegistryExpiry = supplement.RegistryExpiry
					}
					if item.Registrar == "" {
						item.Registrar = supplement.Registrar
					}
				}
				writeDomainJSON(w, domainInfo(item, time.Now()))
				return
			}
			http.NotFound(w, r)
			return
		}
		now := time.Now()
		result := make([]dnsDomainInfo, 0, len(domains))
		for _, item := range domains {
			result = append(result, domainInfo(item, now))
		}
		writeDomainJSON(w, struct {
			Domains []dnsDomainInfo `json:"domains"`
		}{result})
		return
	}

	root := domainlookup.RegistrationName(name)
	var registration domainlookup.Domain
	for _, item := range domains {
		if (item.Name == root || item.Name == name) && !item.ExpiresAt.IsZero() {
			registration = item
			break
		}
	}
	if registration.ExpiresAt.IsZero() && provider == "alidns" && err != nil {
		lookup, cancelLookup := context.WithTimeout(ctx, 4*time.Second)
		defer cancelLookup()
		if secret, secretErr := s.openDNSSecret(sealed); secretErr == nil {
			if item, lookupErr := domainlookup.LookupAliyun(lookup, &s.domainLookup.client, secret.AccessKeyID, secret.AccessKeySecret, root); lookupErr == nil {
				registration = item
			}
		}
	}
	if registration.ExpiresAt.IsZero() {
		registration, _ = s.lookupPublicRegistration(ctx, root)
	}
	writeDomainJSON(w, registrationExpiryView(registration, time.Now()))
}

func (s *server) openDNSSecret(sealed []byte) (store.DNSSecret, error) {
	var secret store.DNSSecret
	plain, err := s.store.Open(sealed)
	if err != nil {
		return secret, err
	}
	err = json.Unmarshal(plain, &secret)
	return secret, err
}

func (s *server) lookupInventory(ctx context.Context, provider string, sealed []byte, includeRegistration bool) ([]domainlookup.Domain, error) {
	key := inventoryKey{credentialHash: sha256.Sum256(sealed), includeRegistration: includeRegistration}
	return s.domainLookup.inventory.get(ctx, key, 5*time.Minute, func(lookup context.Context) ([]domainlookup.Domain, error) {
		secret, err := s.openDNSSecret(sealed)
		if err != nil {
			return nil, err
		}
		switch provider {
		case "cloudflare":
			return domainlookup.ListCloudflare(lookup, &s.domainLookup.client, secret.Token, includeRegistration)
		case "alidns":
			return domainlookup.ListAliyun(lookup, &s.domainLookup.client, secret.AccessKeyID, secret.AccessKeySecret, includeRegistration)
		case "dnspod":
			return domainlookup.ListDNSPod(lookup, s.domainLookup.client.Transport, secret.SecretID, secret.SecretKey, includeRegistration)
		default:
			return nil, errors.New("unsupported DNS provider")
		}
	})
}

func (s *server) lookupPublicRegistration(ctx context.Context, name string) (domainlookup.Domain, error) {
	return s.domainLookup.publicRegistration.get(ctx, name, time.Hour, func(lookup context.Context) (domainlookup.Domain, error) {
		if strings.HasSuffix(name, ".cn") {
			domain, err := domainlookup.LookupCNNIC(lookup, name)
			domain.RegistryExpiry = !domain.ExpiresAt.IsZero()
			return domain, err
		}
		endpoints, err := s.domainLookup.registry.get(lookup, "", 24*time.Hour, func(bootstrap context.Context) (map[string]string, error) {
			return domainlookup.RDAPServices(bootstrap, &s.domainLookup.client)
		})
		if err != nil {
			return domainlookup.Domain{}, err
		}
		_, tld, _ := strings.Cut(name, ".")
		for {
			if base := endpoints[tld]; base != "" {
				return domainlookup.LookupRDAP(lookup, &s.domainLookup.client, base, name)
			}
			var found bool
			if _, tld, found = strings.Cut(tld, "."); !found {
				return domainlookup.Domain{}, nil
			}
		}
	})
}

func writeDomainJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}
