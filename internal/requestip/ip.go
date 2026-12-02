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
		proxies = append(proxies, p.Masked())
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
	if !p.contains(peer) {
		return peer.String()
	}

	forwarded := r.Header.Values("X-Forwarded-For")
	if len(forwarded) == 0 {
		if ip, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get("X-Real-IP"))); err == nil && ip.Zone() == "" {
			return ip.Unmap().String()
		}
		return peer.String()
	}

	// The trusted peer supplies the rightmost hop. Ignore anything beyond an untrusted hop.
	hops := strings.Split(strings.Join(forwarded, ","), ",")
	current := peer
	for i := len(hops) - 1; i >= 0 && p.contains(current); i-- {
		hop := strings.TrimSpace(hops[i])
		if hop == "" {
			continue
		}
		ip, err := netip.ParseAddr(hop)
		if err != nil || ip.Zone() != "" {
			return peer.String()
		}
		current = ip.Unmap()
	}
	return current.String()
}

func (p Proxies) contains(ip netip.Addr) bool {
	for _, prefix := range p {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}
