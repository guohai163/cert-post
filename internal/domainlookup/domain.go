// Package domainlookup reads DNS inventories and domain registration metadata.
package domainlookup

import "time"

type Domain struct {
	Name           string
	NameServers    []string
	ExpiresAt      time.Time
	Registrar      string
	RegistryExpiry bool
}
