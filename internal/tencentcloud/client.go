package tencentcloud

import (
	"errors"
	"net/http"

	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/profile"
)

func Configure(client *common.Client, transport http.RoundTripper, secretID, secretKey string) {
	if transport == nil {
		transport = http.DefaultTransport
	}
	settings := profile.NewClientProfile()
	settings.HttpProfile.ReqTimeout = 20
	client.Init("").WithCredential(common.NewCredential(secretID, secretKey)).WithProfile(settings).
		WithHttpTransport(noRedirects{transport})
}

type noRedirects struct{ http.RoundTripper }

func (t noRedirects) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := t.RoundTripper.RoundTrip(request)
	if err == nil && response.StatusCode >= 300 && response.StatusCode < 400 {
		response.Body.Close()
		return nil, errors.New("unexpected Tencent Cloud API redirect")
	}
	return response, err
}
