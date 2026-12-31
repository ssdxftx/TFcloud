package plugins

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"tfcloud/internal/sign"
)

type staticTransport struct {
	body   string
	status int
}

func (t staticTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: t.status,
		Body:       io.NopCloser(strings.NewReader(t.body)),
		Header:     make(http.Header),
		Request:    r,
	}, nil
}

func newStaticHTTP(body string) *sign.HTTP {
	return newStaticHTTPWithStatus(body, http.StatusOK)
}

func newStaticHTTPWithStatus(body string, status int) *sign.HTTP {
	client := sign.NewHTTPWithPrivateEndpoints()
	client.Client.Transport = staticTransport{body: body, status: status}
	return client
}

func newTestTiebaClient(body string) *tiebaClient {
	return newTiebaClient(newStaticHTTP(body), map[string]any{"bduss": "test-bduss"})
}

func TestTiebaForumPageHandlesEmptyAndInvalidResponse(t *testing.T) {
	if _, err := newTestTiebaClient("<html>risk control</html>").forumPage(context.Background(), 1); err == nil {
		t.Fatal("非 JSON 风控页应被拒绝")
	}
	if _, err := newTestTiebaClient("{}").forumPage(context.Background(), 1); err != nil {
		t.Fatalf("缺少 forum_list 应按空列表处理: %v", err)
	}
	valid := `{"forum_list":{"gconforum":[],"non-gconforum":[]},"has_more":"0"}`
	if _, err := newTestTiebaClient(valid).forumPage(context.Background(), 1); err != nil {
		t.Fatalf("合法空列表不应报错: %v", err)
	}
}

func TestTiebaFetchUserErrorClassification(t *testing.T) {
	cases := []struct {
		body   string
		status int
		want   string
	}{
		{"{}", http.StatusServiceUnavailable, "UPSTREAM_HTTP_ERROR"},
		{"<html>risk control</html>", http.StatusOK, "UPSTREAM_RESPONSE_INVALID"},
		{"{}", http.StatusOK, "TIEBA_PROFILE_FAILED"},
	}
	for _, tc := range cases {
		c := newTiebaClient(newStaticHTTPWithStatus(tc.body, tc.status), map[string]any{"bduss": "test-bduss"})
		_, err := c.fetchUser(context.Background())
		var signErr *sign.Error
		if !errors.As(err, &signErr) || signErr.Code != tc.want {
			t.Fatalf("错误分类错误: got %v want %s", err, tc.want)
		}
	}
}

type tiebaRouteTransport struct {
	signCalls int
}

func (t *tiebaRouteTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	body := `{}`
	switch r.URL.Path {
	case "/dc/common/tbs":
		body = `{"is_login":1,"tbs":"tbs-test"}`
	case "/c/f/forum/like":
		body = `{"forum_list":{"gconforum":[{"id":"1","name":"forum"}],"non-gconforum":[]},"has_more":"0"}`
	case "/c/c/forum/sign":
		t.signCalls++
		body = `{"error_code":"0","error_msg":"ok"}`
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader(body)),
		Header:     make(http.Header),
		Request:    r,
	}, nil
}

func TestTiebaEmptyRetryTargetsDoNotFullSign(t *testing.T) {
	transport := &tiebaRouteTransport{}
	httpClient := sign.NewHTTPWithPrivateEndpoints()
	httpClient.Client.Transport = transport
	plugin := &Tieba{http: httpClient}
	_, err := plugin.Execute(context.Background(), &sign.Context{
		Action:      "daily_sign",
		Credentials: map[string]any{"bduss": "test-bduss"},
		Options: map[string]any{
			"retry_forum_ids": []any{},
			"profile": map[string]any{
				"liked_forums": map[string]any{
					"items": []any{map[string]any{"fid": "1", "name": "forum"}},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if transport.signCalls != 0 {
		t.Fatalf("空 retry_forum_ids 不应触发全量签到，实际请求 %d 次", transport.signCalls)
	}
}
