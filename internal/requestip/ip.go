package requestip

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
)

type Proxies []netip.Prefix

func Configured() (Proxies, error) {
	var proxies Proxies
	for _, raw := range strings.Split(os.Getenv("TRUSTED_PROXY_CIDRS"), ",") {
		value := strings.TrimSpace(raw)
		if value == "" {
			continue
		}
		p, err := netip.ParsePrefix(value)
		if err != nil {
			return nil, errors.New("TRUSTED_PROXY_CIDRS 需要有效 CIDR")
		}
		proxies = append(proxies, p)
	}
	return proxies, nil
}

func (p Proxies) IP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return ""
	}
	peer = peer.Unmap()
	for _, prefix := range p {
		if prefix.Contains(peer) {
			if ip, err := netip.ParseAddr(r.Header.Get("X-Real-IP")); err == nil {
				return ip.Unmap().String()
			}
		}
	}
	return peer.String()
}
