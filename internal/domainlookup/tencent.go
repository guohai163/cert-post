package domainlookup

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"

	"certpanel/internal/tencentcloud"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	dnspod "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/dnspod/v20210323"
	domainapi "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/domain/v20180808"
)

var errDNSPodInventory = errors.New("could not list Tencent Cloud DNSPod domains")

// ListDNSPod lists DNS zones and, when authorized, attaches Tencent Cloud registration details.
func ListDNSPod(ctx context.Context, transport http.RoundTripper, secretID, secretKey string, includeRegistration bool) ([]Domain, error) {
	if secretID == "" || secretKey == "" {
		return nil, errDNSPodInventory
	}
	client := new(dnspod.Client)
	tencentcloud.Configure(&client.Client, transport, secretID, secretKey)
	request := dnspod.NewDescribeDomainListRequest()
	request.Limit = common.Int64Ptr(100)
	byName := make(map[string]Domain)
	for offset := int64(0); ; {
		request.Offset = common.Int64Ptr(offset)
		response, err := client.DescribeDomainListWithContext(ctx, request)
		if err != nil || response.Response == nil || response.Response.DomainCountInfo == nil || response.Response.DomainCountInfo.DomainTotal == nil {
			return nil, errDNSPodInventory
		}
		body := response.Response
		for _, entry := range body.DomainList {
			if entry == nil {
				continue
			}
			var name string
			if entry.Punycode != nil {
				name = normalizedDomainName(*entry.Punycode)
			}
			if name == "" && entry.Name != nil {
				name = normalizedDomainName(*entry.Name)
			}
			if name == "" {
				continue
			}
			zone := Domain{Name: name}
			for _, ns := range common.StringValues(entry.EffectiveDNS) {
				if ns = strings.TrimSpace(ns); ns != "" {
					zone.NameServers = append(zone.NameServers, ns)
				}
			}
			byName[name] = zone
		}
		offset += int64(len(body.DomainList))
		if uint64(offset) >= *body.DomainCountInfo.DomainTotal {
			break
		}
		if len(body.DomainList) == 0 {
			return nil, errDNSPodInventory
		}
	}

	if includeRegistration && len(byName) > 0 {
		addTencentRegistrations(ctx, transport, secretID, secretKey, byName)
	}
	domains := make([]Domain, 0, len(byName))
	for _, zone := range byName {
		domains = append(domains, zone)
	}
	sort.Slice(domains, func(i, j int) bool { return domains[i].Name < domains[j].Name })
	return domains, nil
}

func addTencentRegistrations(ctx context.Context, transport http.RoundTripper, secretID, secretKey string, zones map[string]Domain) {
	client := new(domainapi.Client)
	tencentcloud.Configure(&client.Client, transport, secretID, secretKey)
	request := domainapi.NewDescribeDomainNameListRequest()
	request.Limit = common.Uint64Ptr(100)
	for offset := uint64(0); ; {
		request.Offset = common.Uint64Ptr(offset)
		response, err := client.DescribeDomainNameListWithContext(ctx, request)
		if err != nil || response.Response == nil || response.Response.TotalCount == nil {
			return
		}
		body := response.Response
		for _, entry := range body.DomainSet {
			if entry == nil || entry.DomainName == nil {
				continue
			}
			name := normalizedDomainName(*entry.DomainName)
			zone, ok := zones[name]
			if !ok {
				continue
			}
			zone.Registrar = "Tencent Cloud"
			if entry.ExpirationDate != nil {
				zone.ExpiresAt = tencentExpiration(*entry.ExpirationDate)
			}
			zones[name] = zone
		}
		offset += uint64(len(body.DomainSet))
		if len(body.DomainSet) == 0 || offset >= *body.TotalCount {
			return
		}
	}
}

func tencentExpiration(value string) time.Time {
	location := time.FixedZone("UTC+8", 8*60*60)
	for _, layout := range []string{time.RFC3339, time.DateTime, time.DateOnly} {
		if date, err := time.ParseInLocation(layout, strings.TrimSpace(value), location); err == nil {
			return date
		}
	}
	return time.Time{}
}
