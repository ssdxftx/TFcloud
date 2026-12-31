package plugins

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"tfcloud/internal/sign"
)

type picaTestTransport func(*http.Request) (*http.Response, error)

func (f picaTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func newPicaTestHTTP(fn picaTestTransport) *sign.HTTP {
	h := sign.NewHTTPWithPrivateEndpoints()
	h.Client.Transport = fn
	return h
}

func picaJSONResponse(r *http.Request, body string) *http.Response {
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    r,
	}
}

func TestPicacomicAPISuccessRequiresNonNullError(t *testing.T) {
	cases := []struct {
		body    string
		wantErr bool
	}{
		{`{"code":200,"error":0,"message":"success","data":{}}`, false},
		{`{"code":200,"error":null,"message":"success","data":{}}`, true},
		{`{"code":200,"message":"success","data":{}}`, true},
	}
	for _, tc := range cases {
		body := tc.body
		c := &picaClient{
			http: newPicaTestHTTP(func(r *http.Request) (*http.Response, error) {
				return picaJSONResponse(r, body), nil
			}),
			creds: map[string]any{},
		}
		_, err := c.apiRequest(context.Background(), "GET", "users/profile", nil, "token", false)
		if tc.wantErr && err == nil {
			t.Fatalf("error 缺失/null 应判失败: %s", body)
		}
		if !tc.wantErr && err != nil {
			t.Fatalf("合法响应不应失败: %v", err)
		}
	}
}

func TestPicacomicPunchInSendsEmptyBody(t *testing.T) {
	var gotBody []byte
	c := &picaClient{
		http: newPicaTestHTTP(func(r *http.Request) (*http.Response, error) {
			if r.Body != nil {
				gotBody, _ = io.ReadAll(r.Body)
			}
			return picaJSONResponse(r, `{"code":200,"error":0,"message":"success","data":{}}`), nil
		}),
		creds: map[string]any{},
	}
	if _, err := c.apiRequest(context.Background(), "POST", "users/punch-in", nil, "token", false); err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	if len(gotBody) != 0 {
		t.Fatalf("punch-in 应发送空 body，实际 %q", gotBody)
	}
}

func TestPicacomicStrictPunchedAndMetrics(t *testing.T) {
	if picaStrictTrue(1) || picaStrictTrue("true") {
		t.Fatal("isPunched 只接受真正的布尔 true")
	}
	if !picaStrictTrue(true) {
		t.Fatal("布尔 true 应判定为已签到")
	}
	rec := picaRecord("succeeded", "u", map[string]any{"level": -2, "exp": -5}, 0, "ok")
	if sign.ValueInt(rec.Metrics["level"]) != 0 || sign.ValueInt(rec.Metrics["experience"]) != 0 {
		t.Fatalf("指标应钳制为非负: %#v", rec.Metrics)
	}
}

func TestPicacomicAccountIDFallsBackToUsernameHash(t *testing.T) {
	c := &picaClient{creds: map[string]any{"username": "User@Example.com"}}
	got := c.accountIdentifier(map[string]any{"profile": map[string]any{}})
	if len(got) != 24 {
		t.Fatalf("缺少 _id 时应回退 sha256(username) 前 24 位，实际 %q", got)
	}
}
