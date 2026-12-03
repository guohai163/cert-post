// Package protocol defines the certificate set exchanged with an authorized machine.
package protocol

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net"
	"strings"
	"time"
)

type Certificate struct {
	ID        int64     `json:"id"`
	Domain    string    `json:"domain"`
	Version   string    `json:"version"`
	ExpiresAt time.Time `json:"expires_at"`
}

type Bundle struct {
	Certificate
	Cert      string `json:"cert_pem"`
	Chain     string `json:"chain_pem"`
	Fullchain string `json:"fullchain_pem"`
	Privkey   string `json:"privkey_pem"`
}

func NormalizeDomain(input string) (string, error) {
	name := strings.ToLower(strings.TrimSpace(input))
	name = strings.TrimSuffix(strings.TrimPrefix(name, "*."), ".")
	labels := strings.Split(name, ".")
	invalid := errors.New("请输入有效的完整域名，国际化域名请使用 Punycode")
	if len(name) > 253 || len(labels) < 2 || net.ParseIP(name) != nil {
		return "", invalid
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", invalid
		}
		for _, ch := range label {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
				return "", invalid
			}
		}
	}
	return name, nil
}

func certificates(value string) ([]*x509.Certificate, error) {
	var result []*x509.Certificate
	rest := bytes.TrimSpace([]byte(value))
	for len(rest) > 0 {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, errors.New("invalid certificate PEM")
		}
		block, tail := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, errors.New("invalid certificate PEM")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		result = append(result, cert)
		rest = bytes.TrimSpace(tail)
	}
	if len(result) == 0 {
		return nil, errors.New("missing certificate")
	}
	return result, nil
}

// ValidateBundle checks the immutable version and all four files before publication or installation.
// The HTTPS control plane authenticates the publisher; the chain may come from the staging CA.
func ValidateBundle(b Bundle, now time.Time) error {
	name, err := NormalizeDomain(b.Domain)
	if err != nil || name != b.Domain || b.ID <= 0 {
		return errors.New("invalid certificate identity")
	}
	leaves, err := certificates(b.Cert)
	if err != nil || len(leaves) != 1 {
		return errors.New("invalid leaf certificate")
	}
	leaf := leaves[0]
	sum := sha256.Sum256(leaf.Raw)
	if b.Version != hex.EncodeToString(sum[:]) || !b.ExpiresAt.Equal(leaf.NotAfter) {
		return errors.New("certificate version or expiration time does not match")
	}
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return errors.New("certificate is outside its validity period")
	}
	if len(leaf.DNSNames) != 2 || !((leaf.DNSNames[0] == name && leaf.DNSNames[1] == "*."+name) || (leaf.DNSNames[1] == name && leaf.DNSNames[0] == "*."+name)) {
		return errors.New("certificate must cover the base domain and its wildcard")
	}
	if _, err = tls.X509KeyPair([]byte(b.Cert), []byte(b.Privkey)); err != nil {
		return errors.New("certificate and private key do not match")
	}
	chain, err := certificates(b.Chain)
	if err != nil {
		return err
	}
	all, err := certificates(b.Fullchain)
	if err != nil || len(all) != 1+len(chain) || !leaf.Equal(all[0]) {
		return errors.New("full certificate chain does not match")
	}
	prev := leaf
	for i, parent := range chain {
		if !parent.Equal(all[i+1]) || prev.CheckSignatureFrom(parent) != nil {
			return errors.New("certificate chain signature verification failed")
		}
		prev = parent
	}
	return nil
}
