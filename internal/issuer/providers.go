package issuer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"certpanel/internal/store"
	openapi "github.com/alibabacloud-go/darabonba-openapi/v2/client"
	"github.com/alibabacloud-go/tea/dara"
	ali "github.com/go-acme/alidns-20150109/v4/client"
)

func challengeValue(keyAuth string) string {
	h := sha256.Sum256([]byte(keyAuth))
	return base64.RawURLEncoding.EncodeToString(h[:])
}
func newDNSAPI(provider string, secret store.DNSSecret) (recordAPI, error) {
	switch provider {
	case "cloudflare":
		if secret.Token == "" {
			return nil, errors.New("缺少 Cloudflare Token")
		}
		return &cloudflareAPI{base: "https://api.cloudflare.com/client/v4", token: secret.Token, client: &http.Client{Timeout: 25 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
	case "alidns":
		if secret.AccessKeyID == "" || secret.AccessKeySecret == "" {
			return nil, errors.New("缺少阿里云 AccessKey")
		}
		cfg := new(openapi.Config).SetAccessKeyId(secret.AccessKeyID).SetAccessKeySecret(secret.AccessKeySecret).SetRegionId("cn-hangzhou").SetReadTimeout(20000).SetConnectTimeout(10000)
		api, err := ali.NewClient(cfg)
		if err != nil {
			return nil, err
		}
		return &alicloudAPI{api}, nil
	case "dnspod":
		if secret.SecretID == "" || secret.SecretKey == "" {
			return nil, errors.New("缺少腾讯云 SecretId 或 SecretKey")
		}
		return newDNSPodAPI(secret, nil), nil
	default:
		return nil, errors.New("未知 DNS 服务商")
	}
}

type cloudflareAPI struct {
	base, token string
	client      *http.Client
}
type cfResponse struct {
	Success    bool
	Result     json.RawMessage
	ResultInfo struct {
		TotalPages int `json:"total_pages"`
	} `json:"result_info"`
	Errors []struct{ Code int }
}

func (c *cloudflareAPI) call(ctx context.Context, method, path string, body any) (cfResponse, error) {
	var res cfResponse
	var input io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return res, err
		}
		input = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, input)
	if err != nil {
		return res, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return res, errors.New("Cloudflare API 连接失败")
	}
	defer resp.Body.Close()
	if err = json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&res); err != nil {
		return res, errors.New("Cloudflare API 返回无效响应")
	}
	if resp.StatusCode/100 != 2 || !res.Success {
		if method == http.MethodDelete && len(res.Errors) > 0 && res.Errors[0].Code == 81044 {
			return res, nil
		}
		return res, fmt.Errorf("Cloudflare API 请求失败（HTTP %d）", resp.StatusCode)
	}
	return res, nil
}
func (c *cloudflareAPI) path(ctx context.Context, zone string) (string, error) {
	resp, err := c.call(ctx, http.MethodGet, "/zones?name="+url.QueryEscape(zone), nil)
	if err != nil {
		return "", err
	}
	var zones []struct{ ID, Name string }
	if err = json.Unmarshal(resp.Result, &zones); err != nil {
		return "", err
	}
	for _, z := range zones {
		if z.ID != "" && strings.EqualFold(z.Name, zone) {
			return "/zones/" + url.PathEscape(z.ID) + "/dns_records", nil
		}
	}
	return "", errors.New("Cloudflare Token 无权访问目标区域")
}
func (c *cloudflareAPI) Create(ctx context.Context, r record) (string, error) {
	path, err := c.path(ctx, r.zone)
	if err != nil {
		return "", err
	}
	resp, err := c.call(ctx, http.MethodPost, path, map[string]any{"name": r.name, "type": "TXT", "ttl": 120, "content": strconv.Quote(r.value)})
	if err != nil {
		return "", err
	}
	var result struct{ ID string }
	err = json.Unmarshal(resp.Result, &result)
	return result.ID, err
}
func (c *cloudflareAPI) Remove(ctx context.Context, r record) error {
	path, err := c.path(ctx, r.zone)
	if err != nil {
		return err
	}
	// Even when the ID is known, verify its current value in case a DNS
	// administrator has repurposed that record since our last attempt.
	for page := 1; ; page++ {
		q := url.Values{"type": {"TXT"}, "name": {r.name}, "page": {strconv.Itoa(page)}, "per_page": {"100"}}
		resp, err := c.call(ctx, http.MethodGet, path+"?"+q.Encode(), nil)
		if err != nil {
			return err
		}
		var items []struct{ ID, Name, Type, Content string }
		if err = json.Unmarshal(resp.Result, &items); err != nil {
			return err
		}
		for _, i := range items {
			if i.ID != "" && (r.id == "" || r.id == i.ID) && i.Type == "TXT" && strings.EqualFold(i.Name, r.name) && (i.Content == r.value || i.Content == strconv.Quote(r.value)) {
				_, err = c.call(ctx, http.MethodDelete, path+"/"+url.PathEscape(i.ID), nil)
				return err
			}
		}
		if page >= resp.ResultInfo.TotalPages {
			return nil
		}
	}
}

type alicloudAPI struct{ client *ali.Client }

func (a *alicloudAPI) Create(ctx context.Context, r record) (string, error) {
	req := new(ali.AddDomainRecordRequest).SetDomainName(r.zone).SetRR(r.rr()).SetType("TXT").SetValue(r.value).SetTTL(600)
	res, err := ali.AddDomainRecordWithContext(ctx, a.client, req, &dara.RuntimeOptions{})
	if err != nil {
		return "", errors.New("阿里云创建 TXT 记录失败，请检查域名和 RAM 权限")
	}
	if res == nil || res.Body == nil || res.Body.RecordId == nil {
		return "", errors.New("阿里云返回无效记录 ID")
	}
	return *res.Body.RecordId, nil
}
func (a *alicloudAPI) Remove(ctx context.Context, r record) error {
	for page := int64(1); ; page++ {
		req := new(ali.DescribeDomainRecordsRequest).SetDomainName(r.zone).SetType("TXT").SetRRKeyWord(r.rr()).SetValueKeyWord(r.value).SetSearchMode("EXACT").SetPageSize(100).SetPageNumber(page)
		res, err := ali.DescribeDomainRecordsWithContext(ctx, a.client, req, &dara.RuntimeOptions{})
		if err != nil {
			return errors.New("阿里云读取 TXT 记录失败，请检查 RAM 权限")
		}
		if res == nil || res.Body == nil || res.Body.DomainRecords == nil || res.Body.TotalCount == nil {
			return errors.New("阿里云返回无效记录清单")
		}
		for _, i := range res.Body.DomainRecords.Record {
			if i != nil && i.RecordId != nil && (r.id == "" || *i.RecordId == r.id) && i.Type != nil && *i.Type == "TXT" && i.RR != nil && strings.EqualFold(*i.RR, r.rr()) && i.Value != nil && *i.Value == r.value {
				_, err = ali.DeleteDomainRecordWithContext(ctx, a.client, new(ali.DeleteDomainRecordRequest).SetRecordId(*i.RecordId), &dara.RuntimeOptions{})
				if err != nil {
					return errors.New("阿里云删除验证记录失败，请检查 RAM 权限")
				}
				return nil
			}
		}
		if page*100 >= *res.Body.TotalCount {
			return nil
		}
	}
}
