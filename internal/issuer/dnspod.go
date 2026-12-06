package issuer

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"certpanel/internal/store"
	"certpanel/internal/tencentcloud"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	tcerrors "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/errors"
	dnspod "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/dnspod/v20210323"
)

type dnsPodAPI struct{ client *dnspod.Client }

func newDNSPodAPI(secret store.DNSSecret, transport http.RoundTripper) *dnsPodAPI {
	client := new(dnspod.Client)
	tencentcloud.Configure(&client.Client, transport, secret.SecretID, secret.SecretKey)
	return &dnsPodAPI{client}
}

func (a *dnsPodAPI) Create(ctx context.Context, r record) (string, error) {
	request := dnspod.NewCreateRecordRequest()
	request.Domain = &r.zone
	request.SubDomain = common.StringPtr(r.rr())
	request.RecordType = common.StringPtr("TXT")
	request.RecordLine = common.StringPtr("默认")
	request.Value = &r.value
	response, err := a.client.CreateRecordWithContext(ctx, request)
	if err != nil {
		return "", errors.New("腾讯云 DNSPod 创建 TXT 记录失败，请检查域名和 CAM 权限")
	}
	if response.Response == nil || response.Response.RecordId == nil || *response.Response.RecordId == 0 {
		return "", errors.New("腾讯云 DNSPod 返回无效记录 ID")
	}
	return strconv.FormatUint(*response.Response.RecordId, 10), nil
}

func (a *dnsPodAPI) Remove(ctx context.Context, r record) error {
	request := dnspod.NewDescribeRecordListRequest()
	request.Domain = &r.zone
	rr := r.rr()
	request.SubDomain = &rr
	request.RecordType = common.StringPtr("TXT")
	request.ErrorOnEmpty = common.StringPtr("no")
	request.Limit = common.Uint64Ptr(100)
	for offset := uint64(0); ; {
		request.Offset = common.Uint64Ptr(offset)
		response, err := a.client.DescribeRecordListWithContext(ctx, request)
		if err != nil {
			var apiErr *tcerrors.TencentCloudSDKError
			if errors.As(err, &apiErr) && apiErr.GetCode() == dnspod.RESOURCENOTFOUND_NODATAOFRECORD {
				return nil
			}
			return errors.New("腾讯云 DNSPod 读取 TXT 记录失败，请检查 CAM 权限")
		}
		body := response.Response
		if body == nil || body.RecordCountInfo == nil || body.RecordCountInfo.TotalCount == nil {
			return errors.New("腾讯云 DNSPod 返回无效记录清单")
		}
		for _, item := range body.RecordList {
			if item == nil || item.RecordId == nil || *item.RecordId == 0 || item.Name == nil || !strings.EqualFold(*item.Name, rr) || item.Type == nil || *item.Type != "TXT" || item.Value == nil {
				continue
			}
			if (*item.Value != r.value && *item.Value != strconv.Quote(r.value)) || (r.id != "" && r.id != strconv.FormatUint(*item.RecordId, 10)) {
				continue
			}
			remove := dnspod.NewDeleteRecordRequest()
			remove.Domain, remove.RecordId = &r.zone, item.RecordId
			if response, err := a.client.DeleteRecordWithContext(ctx, remove); err != nil || response.Response == nil {
				return errors.New("腾讯云 DNSPod 删除验证记录失败，请检查 CAM 权限")
			}
			return nil
		}
		offset += uint64(len(body.RecordList))
		if offset >= *body.RecordCountInfo.TotalCount {
			return nil
		}
		if len(body.RecordList) == 0 {
			return errors.New("腾讯云 DNSPod 返回不完整的记录清单")
		}
	}
}
