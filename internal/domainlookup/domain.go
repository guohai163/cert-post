// Package domainlookup reads DNS inventories and domain registration metadata.
package domainlookup

import (
	"strings"
	"time"

	"certpanel/internal/protocol"
	"golang.org/x/net/idna"
)

type Domain struct {
	Name           string
	NameServers    []string
	ExpiresAt      time.Time
	Registrar      string
	RegistryExpiry bool
}

func normalizedDomainName(value string) string {
	ascii, err := idna.Lookup.ToASCII(strings.TrimSpace(value))
	if err != nil {
		return ""
	}
	name, _ := protocol.NormalizeDomain(ascii)
	return name
}
