package domainlookup

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"certpanel/internal/protocol"
	openapi "github.com/alibabacloud-go/darabonba-openapi/v2/client"
	openapiutil "github.com/alibabacloud-go/darabonba-openapi/v2/utils"
	"github.com/alibabacloud-go/tea/dara"
	ali "github.com/go-acme/alidns-20150109/v4/client"
	"golang.org/x/net/idna"
)

const aliyunPageSize = 100

var errAliyunDNS = errors.New("could not list Alibaba Cloud DNS domains")
var errAliyunRegistrar = errors.New("could not read Alibaba Cloud domain registrations")

// ListAliyun lists domains hosted in AliDNS, optionally with registration details
// if the RAM identity can read the registration service.
func ListAliyun(ctx context.Context, client *http.Client, accessKey, secret string, includeRegistration bool) ([]Domain, error) {
	if accessKey == "" || secret == "" {
		return nil, errAliyunDNS
	}
	dns, err := ali.NewClient(aliyunConfig(client, accessKey, secret))
	if err != nil {
		return nil, errAliyunDNS
	}

	byName := make(map[string]Domain)
	var entriesRead int64
	for page := int64(1); ; page++ {
		request := new(ali.DescribeDomainsRequest).SetPageNumber(page).SetPageSize(aliyunPageSize)
		response, err := ali.DescribeDomainsWithContext(ctx, dns, request, &dara.RuntimeOptions{})
		if err != nil || response == nil || response.Body == nil || response.Body.TotalCount == nil {
			return nil, errAliyunDNS
		}

		body := response.Body
		if *body.TotalCount == 0 {
			break
		}
		if body.Domains == nil || len(body.Domains.Domain) == 0 {
			return nil, errAliyunDNS
		}
		for _, entry := range body.Domains.Domain {
			if entry == nil {
				continue
			}
			name := aliyunDomainName(dara.StringValue(entry.DomainName))
			if punycode := aliyunDomainName(dara.StringValue(entry.PunyCode)); punycode != "" {
				name = punycode
			}
			if name == "" {
				continue
			}
			domain := Domain{Name: name}
			if dara.BoolValue(entry.AliDomain) {
				domain.Registrar = "Alibaba Cloud"
			}
			if entry.DnsServers != nil {
				for _, value := range entry.DnsServers.DnsServer {
					nameserver := strings.TrimSpace(dara.StringValue(value))
					if nameserver != "" {
						domain.NameServers = append(domain.NameServers, nameserver)
					}
				}
			}
			byName[name] = domain
		}

		entriesRead += int64(len(body.Domains.Domain))
		if entriesRead >= *body.TotalCount {
			break
		}
	}

	if includeRegistration && len(byName) > 0 {
		registrations, _ := aliyunRegistrations(ctx, client, accessKey, secret, "")
		for name, registration := range registrations {
			if domain, ok := byName[name]; ok {
				domain.ExpiresAt = registration.ExpiresAt
				domain.Registrar = registration.Registrar
				byName[name] = domain
			}
		}
	}
	domains := make([]Domain, 0, len(byName))
	for _, domain := range byName {
		domains = append(domains, domain)
	}
	sort.Slice(domains, func(i, j int) bool { return domains[i].Name < domains[j].Name })
	return domains, nil
}

// LookupAliyun reads one domain registration without requiring AliDNS access.
func LookupAliyun(ctx context.Context, client *http.Client, accessKey, secret, name string) (Domain, error) {
	name = aliyunDomainName(name)
	if accessKey == "" || secret == "" || name == "" {
		return Domain{}, errAliyunRegistrar
	}
	registrations, err := aliyunRegistrations(ctx, client, accessKey, secret, name)
	if err != nil {
		return Domain{}, err
	}
	if registration, ok := registrations[name]; ok {
		return registration, nil
	}
	return Domain{}, errAliyunRegistrar
}

func aliyunRegistrations(ctx context.Context, client *http.Client, accessKey, secret, domainName string) (map[string]Domain, error) {
	config := aliyunConfig(client, accessKey, secret).SetEndpoint("domain.aliyuncs.com")
	registrar, err := openapi.NewClient(config)
	if err != nil {
		return nil, errAliyunRegistrar
	}
	params := &openapi.Params{
		Action:      dara.String("QueryDomainList"),
		Version:     dara.String("2018-01-29"),
		Protocol:    dara.String("HTTPS"),
		Pathname:    dara.String("/"),
		Method:      dara.String(http.MethodPost),
		AuthType:    dara.String("AK"),
		Style:       dara.String("RPC"),
		ReqBodyType: dara.String("formData"),
		BodyType:    dara.String("json"),
	}

	registrations := make(map[string]Domain)
	for page := 1; ; page++ {
		query := map[string]any{"PageNum": page, "PageSize": aliyunPageSize}
		if domainName != "" {
			query["DomainName"] = domainName
		}
		request := &openapi.OpenApiRequest{Query: openapiutil.Query(query)}
		response, err := registrar.CallApiWithCtx(ctx, params, request, &dara.RuntimeOptions{})
		if err != nil {
			return registrations, errAliyunRegistrar
		}
		var result struct {
			Body *struct {
				TotalPageNum int  `json:"TotalPageNum"`
				NextPage     bool `json:"NextPage"`
				Data         struct {
					Domain []struct {
						DomainName         string `json:"DomainName"`
						Registrar          string `json:"Registrar"`
						ExpirationDateLong int64  `json:"ExpirationDateLong"`
					} `json:"Domain"`
				} `json:"Data"`
			} `json:"body"`
		}
		if err := dara.Convert(response, &result); err != nil || result.Body == nil {
			return registrations, errAliyunRegistrar
		}
		for _, entry := range result.Body.Data.Domain {
			name := aliyunDomainName(entry.DomainName)
			if name == "" || (domainName != "" && name != domainName) {
				continue
			}
			domain := Domain{Name: name, Registrar: strings.TrimSpace(entry.Registrar)}
			if domain.Registrar == "" {
				domain.Registrar = "Alibaba Cloud"
			}
			if entry.ExpirationDateLong > 0 {
				domain.ExpiresAt = time.UnixMilli(entry.ExpirationDateLong).UTC()
			}
			registrations[name] = domain
			if domainName != "" {
				return registrations, nil
			}
		}
		if len(result.Body.Data.Domain) == 0 || (!result.Body.NextPage && page >= result.Body.TotalPageNum) {
			return registrations, nil
		}
	}
}

func aliyunDomainName(value string) string {
	ascii, err := idna.Lookup.ToASCII(strings.TrimSpace(value))
	if err != nil {
		return ""
	}
	name, _ := protocol.NormalizeDomain(ascii)
	return name
}

func aliyunConfig(client *http.Client, accessKey, secret string) *openapi.Config {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	direct := *client
	direct.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return new(openapi.Config).SetAccessKeyId(accessKey).SetAccessKeySecret(secret).
		SetRegionId("cn-hangzhou").SetHttpClient(aliyunTransport{&direct})
}

type aliyunTransport struct{ client *http.Client }

func (a aliyunTransport) Call(request *http.Request, _ *http.Transport) (*http.Response, error) {
	response, err := a.client.Do(request)
	if err != nil {
		return nil, err
	}
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		response.Body.Close()
		return nil, errors.New("unexpected Alibaba Cloud API redirect")
	}
	response.Body = struct {
		io.Reader
		io.Closer
	}{io.LimitReader(response.Body, 2<<20), response.Body}
	return response, nil
}
