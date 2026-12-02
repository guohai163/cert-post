package admin

import (
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
)

type ipLookupView struct {
	Page   view
	Action string
	ID     int64
	IP     string
}

type auditIPDetails struct {
	Country string `json:"country"`
	City    string `json:"city"`
	ASN     string `json:"asn"`
	ASNOrg  string `json:"asn_org"`
	Local   bool   `json:"local"`
}

var nonPublicIPRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:2::/48"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("3fff::/20"),
}

var globalIPv6 = netip.MustParsePrefix("2000::/3")

func publicLookupIP(ip netip.Addr) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || (ip.Is6() && !globalIPv6.Contains(ip)) {
		return false
	}
	for _, prefix := range nonPublicIPRanges {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

func (s *server) lookupIP(w http.ResponseWriter, r *http.Request) {
	id, err := idParam(r.PostForm, "id")
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var address string
	clientLookup := r.URL.Path == "/clients/ip-lookup"
	stmt := "SELECT ip FROM audit_events WHERE id=?"
	if clientLookup {
		stmt = "SELECT last_request_ip FROM clients WHERE id=? AND last_request_ip<>''"
	}
	err = s.store.DB.QueryRowContext(r.Context(), stmt, id).Scan(&address)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		w.WriteHeader(http.StatusNotFound)
		return
	case err != nil:
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if clientLookup && address != r.PostForm.Get("ip") {
		w.WriteHeader(http.StatusConflict)
		return
	}
	ip, err := netip.ParseAddr(address)
	if err != nil || ip.Zone() != "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	ip = ip.Unmap()
	details := auditIPDetails{Local: !publicLookupIP(ip)}
	if !details.Local {
		details, err = s.fetchIPDetails(r, ip)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(details)
}

func (s *server) fetchIPDetails(incoming *http.Request, ip netip.Addr) (auditIPDetails, error) {
	var details auditIPDetails
	endpoint := "https://ipconfig.io/json?" + url.Values{"ip": {ip.String()}}.Encode()
	req, err := http.NewRequestWithContext(incoming.Context(), http.MethodGet, endpoint, nil)
	if err != nil {
		return details, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "CertPost-IP-Lookup")
	resp, err := s.ipLookup.Do(req)
	if err != nil {
		return details, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return details, errors.New("unexpected IP lookup status")
	}
	const maxResponse = 64 << 10
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil || len(body) > maxResponse {
		return details, errors.New("invalid IP lookup response size")
	}
	var result *struct {
		Country string          `json:"country"`
		City    string          `json:"city"`
		ASN     json.RawMessage `json:"asn"`
		ASNOrg  string          `json:"asn_org"`
	}
	if err := json.Unmarshal(body, &result); err != nil || result == nil {
		return details, errors.New("invalid IP lookup response")
	}
	details.Country, details.City, details.ASNOrg = result.Country, result.City, result.ASNOrg
	if len(result.ASN) > 0 && json.Unmarshal(result.ASN, &details.ASN) != nil {
		number, err := strconv.ParseUint(string(result.ASN), 10, 32)
		if err != nil {
			return details, errors.New("invalid IP lookup ASN")
		}
		details.ASN = "AS" + strconv.FormatUint(number, 10)
	}
	if len(details.Country) > 128 || len(details.City) > 256 || len(details.ASN) > 64 || len(details.ASNOrg) > 512 {
		return details, errors.New("IP lookup fields exceed their limits")
	}
	return details, nil
}
