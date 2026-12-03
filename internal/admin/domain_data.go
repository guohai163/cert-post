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
	client    http.Client
	inventory lookupCache[[32]byte, []domainlookup.Domain]
	registry  lookupCache[string, map[string]string]
	rdap      lookupCache[string, time.Time]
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

func (s *server) lookupDomainData(w http.ResponseWriter, r *http.Request) {
	id, err := idParam(r.URL.Query(), "id")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	inventory := r.URL.Path == "/credentials/domains"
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

	domains, err := s.lookupInventory(ctx, provider, sealed)
	if inventory {
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		now := time.Now()
		result := make([]dnsDomainInfo, 0, len(domains))
		for _, item := range domains {
			result = append(result, dnsDomainInfo{
				Name: item.Name, NameServers: item.NameServers, Registrar: item.Registrar,
				Expiration: expirationView(item.ExpiresAt, now),
			})
		}
		writeDomainJSON(w, struct {
			Domains []dnsDomainInfo `json:"domains"`
		}{result})
		return
	}

	root := domainlookup.RegistrationName(name)
	var expiry time.Time
	for _, item := range domains {
		if item.Name == root || item.Name == name {
			if !item.ExpiresAt.IsZero() {
				expiry = item.ExpiresAt
				break
			}
		}
	}
	if expiry.IsZero() && provider == "alidns" && err != nil {
		lookup, cancelLookup := context.WithTimeout(ctx, 4*time.Second)
		defer cancelLookup()
		if secret, secretErr := s.openDNSSecret(sealed); secretErr == nil {
			if registration, lookupErr := domainlookup.LookupAliyun(lookup, &s.domainLookup.client, secret.AccessKeyID, secret.AccessKeySecret, root); lookupErr == nil {
				expiry = registration.ExpiresAt
			}
		}
	}
	if expiry.IsZero() {
		expiry = s.lookupPublicExpiration(ctx, root)
	}
	writeDomainJSON(w, expirationView(expiry, time.Now()))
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

func (s *server) lookupInventory(ctx context.Context, provider string, sealed []byte) ([]domainlookup.Domain, error) {
	return s.domainLookup.inventory.get(ctx, sha256.Sum256(sealed), 5*time.Minute, func(lookup context.Context) ([]domainlookup.Domain, error) {
		secret, err := s.openDNSSecret(sealed)
		if err != nil {
			return nil, err
		}
		if provider == "cloudflare" {
			return domainlookup.ListCloudflare(lookup, &s.domainLookup.client, secret.Token)
		}
		return domainlookup.ListAliyun(lookup, &s.domainLookup.client, secret.AccessKeyID, secret.AccessKeySecret)
	})
}

func (s *server) lookupPublicExpiration(ctx context.Context, name string) time.Time {
	expiry, _ := s.domainLookup.rdap.get(ctx, name, time.Hour, func(lookup context.Context) (time.Time, error) {
		endpoints, err := s.domainLookup.registry.get(lookup, "", 24*time.Hour, func(bootstrap context.Context) (map[string]string, error) {
			return domainlookup.RDAPServices(bootstrap, &s.domainLookup.client)
		})
		if err != nil {
			return time.Time{}, err
		}
		_, tld, _ := strings.Cut(name, ".")
		for {
			if base := endpoints[tld]; base != "" {
				return domainlookup.RDAPExpiration(lookup, &s.domainLookup.client, base, name)
			}
			var found bool
			if _, tld, found = strings.Cut(tld, "."); !found {
				return time.Time{}, nil
			}
		}
	})
	return expiry
}

func writeDomainJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}
