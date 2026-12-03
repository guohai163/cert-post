package domainlookup

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"
	"time"

	"certpanel/internal/protocol"
)

const cnnicAddress = "whois.cnnic.cn:43"
const cnnicMaxResponseBytes = 64 << 10

var errCNNIC = errors.New("could not read CNNIC WHOIS registration")
var cnnicTimeZone = time.FixedZone("UTC+8", 8*60*60)

// LookupCNNIC queries the IANA-listed WHOIS server for a .cn registration.
func LookupCNNIC(ctx context.Context, name string) (Domain, error) {
	canonical, err := protocol.NormalizeDomain(name)
	if err != nil || canonical != name || !strings.HasSuffix(name, ".cn") {
		return Domain{}, errCNNIC
	}
	lookup, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	domain, err := queryCNNIC(lookup, name)
	if !errors.Is(err, syscall.ECONNRESET) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return domain, err
	}
	timer := time.NewTimer(150 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-lookup.Done():
		return Domain{}, lookup.Err()
	case <-timer.C:
		return queryCNNIC(lookup, name)
	}
}

func queryCNNIC(lookup context.Context, name string) (Domain, error) {
	conn, err := (&net.Dialer{}).DialContext(lookup, "tcp", cnnicAddress)
	if err != nil {
		return Domain{}, fmt.Errorf("connect to CNNIC WHOIS: %w", err)
	}
	defer conn.Close()
	stop := context.AfterFunc(lookup, func() { conn.Close() })
	defer stop()
	deadline, _ := lookup.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return Domain{}, errCNNIC
	}
	if _, err := io.WriteString(conn, name+"\r\n"); err != nil {
		return Domain{}, fmt.Errorf("query CNNIC WHOIS: %w", err)
	}
	body, err := io.ReadAll(io.LimitReader(conn, cnnicMaxResponseBytes+1))
	if err != nil {
		return Domain{}, fmt.Errorf("read CNNIC WHOIS: %w", err)
	}
	if len(body) == 0 {
		return Domain{}, io.ErrUnexpectedEOF
	}
	if len(body) > cnnicMaxResponseBytes {
		return Domain{}, errCNNIC
	}
	return parseCNNIC(name, body)
}

func parseCNNIC(name string, body []byte) (Domain, error) {
	var result Domain
	lines := bufio.NewScanner(bytes.NewReader(body))
	for lines.Scan() {
		field, value, ok := strings.Cut(lines.Text(), ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.ToLower(strings.TrimSpace(field)) {
		case "domain name":
			if !strings.EqualFold(strings.TrimSuffix(value, "."), name) {
				return Domain{}, errCNNIC
			}
			result.Name = name
		case "sponsoring registrar":
			result.Registrar = value
		case "expiration time":
			expiry, err := time.ParseInLocation("2006-01-02 15:04:05", value, cnnicTimeZone)
			if err != nil {
				return Domain{}, errCNNIC
			}
			result.ExpiresAt = expiry.UTC()
		}
	}
	if lines.Err() != nil || result.Name == "" || result.ExpiresAt.IsZero() {
		return Domain{}, errCNNIC
	}
	return result, nil
}
