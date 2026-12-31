package plugins

import (
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"

	"tfcloud/internal/sign"
)

type cloud189RouteTransport map[string]string

func (t cloud189RouteTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	body := t[r.URL.Path]
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    r,
	}, nil
}

func newCloud189HTTP(routes map[string]string) *sign.HTTP {
	client := sign.NewHTTPWithPrivateEndpoints()
	client.Client.Transport = cloud189RouteTransport(routes)
	return client
}

func TestCloud189GetSessionRejectsMissingResCode(t *testing.T) {
	for _, body := range []string{
		`{"sessionKey":"s","accessToken":"a"}`,
		`{"res_code":null,"sessionKey":"s","accessToken":"a"}`,
	} {
		c := &cloud189Client{
			http:  newCloud189HTTP(map[string]string{"/getSessionForPC.action": body}),
			creds: map[string]any{"username": "u", "password": "p"},
		}
		if _, err := c.getSession(context.Background(), map[string]string{"accessToken": "a"}, true); err == nil {
			t.Fatalf("res_code 缺失或为 null 应判定会话无效: %s", body)
		}
	}
}

func TestCloud189RefreshTokenExpiresIn(t *testing.T) {
	cases := []struct {
		body string
		want int
	}{
		{`{"accessToken":"a","refreshToken":"r","expiresIn":1}`, 60},
		{`{"accessToken":"a","refreshToken":"r"}`, 6 * 24 * 60 * 60},
		{`{"accessToken":"a","refreshToken":"r","expiresIn":null}`, 6 * 24 * 60 * 60},
	}
	for _, tc := range cases {
		c := &cloud189Client{
			http:  newCloud189HTTP(map[string]string{"/api/oauth2/refreshToken.do": tc.body}),
			creds: map[string]any{},
		}
		out, err := c.refreshToken(context.Background(), "r")
		if err != nil {
			t.Fatal(err)
		}
		if got := sign.ValueInt(out["expires_in"]); got != tc.want {
			t.Fatalf("expires_in 错误: got %d want %d", got, tc.want)
		}
	}
}

func TestCloud189LoginFormHandlesCaseAndEntities(t *testing.T) {
	page := `<input name='captchaToken' value='a&amp;b'><script>lt = "lt-value"; paramId = "pid"; reqId = "rid";</script>`
	c := newCloud189Client(newCloud189HTTP(map[string]string{"/api/portal/unifyLoginForPC.action": page}), map[string]any{})
	form, err := c.getLoginForm(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if form.Get("captchaToken") != "a&b" || form.Get("paramId") != "pid" {
		t.Fatalf("登录表单解析错误: %#v", form)
	}
}

func TestCloud189CookieJarSharesCookiesAcrossSubdomains(t *testing.T) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	shared := &cloud189CookieJar{jar: jar}
	cloud, _ := url.Parse("https://cloud.189.cn/")
	open, _ := url.Parse("https://open.e.189.cn/")
	shared.SetCookies(cloud, []*http.Cookie{{Name: "sessionKey", Value: "abc", Path: "/"}})
	cookies := shared.Cookies(open)
	if len(cookies) != 1 || cookies[0].Name != "sessionKey" || cookies[0].Value != "abc" {
		t.Fatalf("189 子域之间应共享 Cookie，实际 %#v", cookies)
	}
	other, _ := url.Parse("https://example.com/")
	if got := shared.Cookies(other); len(got) != 0 {
		t.Fatalf("不应把 189 Cookie 发给其它域: %#v", got)
	}
}
