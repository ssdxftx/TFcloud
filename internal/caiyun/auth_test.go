package caiyun

import (
	"context"
	"crypto/aes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func testClient(t *testing.T, ep Endpoints, extra ...Option) *Client {
	t.Helper()
	options := []Option{
		WithEndpoints(ep),
		WithAllowPrivateEndpoints(),
		WithRetryPolicy(2, time.Millisecond),
		WithDeviceIdentity(DeviceIdentity{
			DeviceID:  "BCFF2BBA6881DD8E4971803C63DDB5E4",
			SMID:      "2026010100000000000000000000000000000000000000000000",
			Profile:   deviceModels[2],
			UserAgent: UserAgentFor(deviceModels[2]),
		}),
	}
	options = append(options, extra...)
	return NewClient(options...)
}

// testJWT 组装一个只有 payload 的 JWT，供解析逻辑使用。
func testJWT(exp time.Time, userDomain string) string {
	encode := func(v any) string {
		raw, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	header := encode(map[string]string{"alg": "none", "typ": "JWT"})
	payload := encode(map[string]any{
		"exp": exp.Unix(),
		"sub": map[string]any{"userDomainId": userDomain},
	})
	return header + "." + payload + "." + "sig"
}

func TestParseAuthorization(t *testing.T) {
	colonForm := "Basic " + base64.StdEncoding.EncodeToString([]byte("mobile:13800138000:tok:en"))
	creds, err := ParseAuthorization(colonForm)
	if err != nil {
		t.Fatalf("解析冒号形式失败: %v", err)
	}
	if creds.Phone != "13800138000" || creds.Token != "tok:en" || creds.Platform != "mobile" {
		t.Fatalf("冒号形式解析结果不对: %+v", creds)
	}
	if creds.Authorization != colonForm || creds.AuthBase64 != strings.TrimPrefix(colonForm, "Basic ") {
		t.Fatalf("authorization 归一化结果不对: %+v", creds)
	}

	pipeForm := base64.StdEncoding.EncodeToString([]byte("android|13900139000|pipe-token|1735689600|x"))
	creds, err = ParseAuthorization(pipeForm)
	if err != nil {
		t.Fatalf("解析竖线形式失败: %v", err)
	}
	if creds.Phone != "13900139000" || creds.Token != "pipe-token|1735689600|x" {
		t.Fatalf("竖线形式解析结果不对: %+v", creds)
	}
	if creds.Authorization != "Basic "+pipeForm {
		t.Fatalf("缺少 Basic 前缀时应补齐: %q", creds.Authorization)
	}

	// 青龙导出格式：token 自身是竖线分段，第 4 段是秒级过期时间。
	expiringForm := base64.StdEncoding.EncodeToString([]byte("mobile:13800138000:tok|a|b|1735689600"))
	creds, err = ParseAuthorization(expiringForm)
	if err != nil {
		t.Fatalf("解析带过期时间的 authorization 失败: %v", err)
	}
	if got, want := creds.ExpireAt, int64(1735689600)*1000; got != want {
		t.Fatalf("过期时间解析不对: got=%d want=%d", got, want)
	}

	quoted := `"` + colonForm + `"`
	if _, err := ParseAuthorization(quoted); err != nil {
		t.Fatalf("带引号的 authorization 应被容忍: %v", err)
	}
}

func TestParseAuthorizationRejects(t *testing.T) {
	cases := map[string]string{
		"空值":        "",
		"非法 base64": "Basic !!!not-base64!!!",
		"字段不足":      "Basic " + base64.StdEncoding.EncodeToString([]byte("onlyplatform")),
		"缺手机号":      "Basic " + base64.StdEncoding.EncodeToString([]byte("mobile::token")),
		"缺 token":   "Basic " + base64.StdEncoding.EncodeToString([]byte("mobile:13800138000:")),
	}
	for name, input := range cases {
		if _, err := ParseAuthorization(input); err == nil {
			t.Errorf("%s 应当解析失败: %q", name, input)
		}
	}
}

func TestJWTExpiryAndUserDomain(t *testing.T) {
	token := testJWT(time.Unix(1800000000, 0), "domain-42")
	expiry, ok := JWTExpiry(token)
	if !ok || expiry.Unix() != 1800000000 {
		t.Fatalf("exp 解析失败: ok=%v expiry=%v", ok, expiry)
	}
	millis := testJWT(time.Unix(1800000000, 0), "domain-42")
	parts := strings.Split(millis, ".")
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claim map[string]any
	_ = json.Unmarshal(payload, &claim)
	claim["exp"] = float64(1800000000000)
	raw, _ := json.Marshal(claim)
	millis = parts[0] + "." + base64.RawURLEncoding.EncodeToString(raw) + "." + parts[2]
	if expiry, ok := JWTExpiry(millis); !ok || expiry.Unix() != 1800000000 {
		t.Fatalf("毫秒 exp 应解析为同一时刻: ok=%v expiry=%v", ok, expiry)
	}
	if got := userDomainIDFromJWT(token); got != "domain-42" {
		t.Fatalf("userDomainId 解析失败: %q", got)
	}
	if _, ok := JWTExpiry("not-a-jwt"); ok {
		t.Fatal("非法 JWT 不应解析出过期时间")
	}
	if got := userDomainIDFromJWT(""); got != "" {
		t.Fatalf("空 JWT 应返回空 domain，得到 %q", got)
	}
}

func TestH5SignatureHeaders(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"code":0,"result":1700000000123}`))
	}))
	defer server.Close()
	client := testClient(t, Endpoints{ServerTime: server.URL, Portal: "https://m.mcloud.139.com/portal/mobilecloud/index.html"})

	headers := client.h5SignatureHeaders(context.Background(), "sso-token")
	if headers["x-timestamp"] != "1700000000123" {
		t.Errorf("时钟应取上游返回值，得到 %q", headers["x-timestamp"])
	}
	want := md5Hex(h5SignatureSalt + headers["x-request-id"] + headers["x-timestamp"] + headers["x-nonce"] + h5SignatureSalt)
	if headers["x-signature"] != want {
		t.Errorf("签名不符合 salt+requestId+timestamp+nonce+salt：got=%s want=%s", headers["x-signature"], want)
	}
	if len(headers["x-request-id"]) != 36 || headers["x-request-id"] == headers["x-nonce"] {
		t.Errorf("requestId/nonce 应为两个不同的 UUID：%q / %q", headers["x-request-id"], headers["x-nonce"])
	}
	if !strings.Contains(headers["Referer"], "token=sso-token") || !strings.Contains(headers["Referer"], "targetSourceId=001005") {
		t.Errorf("Referer 必须带上票据与目标来源: %q", headers["Referer"])
	}
}

func TestLoginExchangesTicketForJWT(t *testing.T) {
	jwt := testJWT(time.Now().Add(2*time.Hour), "domain-7")
	var loginBody map[string]any
	var loginHeaders http.Header
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/specToken":
			body, _ := io.ReadAll(r.Body)
			var payload map[string]any
			_ = json.Unmarshal(body, &payload)
			if payload["toSourceId"] != targetSourceID || payload["account"] != "13800138000" {
				t.Errorf("出票请求体不对: %v", payload)
			}
			if auth := r.Header.Get("Authorization"); !strings.HasPrefix(auth, "Basic ") {
				t.Errorf("出票请求缺少 Authorization: %q", auth)
			}
			_, _ = w.Write([]byte(`{"success":true,"code":"0000","data":{"token":"sso-1","result":{"resultCode":"0000"}}}`))
		case "/timestamp":
			_, _ = w.Write([]byte(`{"code":0,"result":1700000000000}`))
		case "/tyrzLogin":
			loginHeaders = r.Header.Clone()
			body, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(body, &loginBody)
			_, _ = w.Write([]byte(`{"code":0,"result":{"token":"` + jwt + `"}}`))
		default:
			t.Errorf("未预期的请求路径: %s", r.URL.Path)
		}
	}))
	defer server.Close()

	client := testClient(t, Endpoints{
		SpecToken:  server.URL + "/specToken",
		TyrzLogin:  server.URL + "/tyrzLogin",
		ServerTime: server.URL + "/timestamp",
		Portal:     "https://m.mcloud.139.com/portal/mobilecloud/index.html",
	})
	result, err := client.Login(context.Background(), "Basic "+base64.StdEncoding.EncodeToString([]byte("mobile:13800138000:tk")), "13800138000")
	if err != nil {
		t.Fatalf("登录失败: %v", err)
	}
	if result.JWTToken != jwt || result.SSOToken != "sso-1" || result.UserDomain != "domain-7" {
		t.Fatalf("登录结果不对: %+v", result)
	}
	if loginBody["token"] != "sso-1" || loginBody["marketName"] != "sign_in_3" || loginBody["sourceId"] != defaultSourceID {
		t.Errorf("tyrzLogin 请求体不对: %v", loginBody)
	}
	for _, key := range []string{"X-Request-Id", "X-Timestamp", "X-Nonce", "X-Signature"} {
		if loginHeaders.Get(key) == "" {
			t.Errorf("tyrzLogin 缺少签名头 %s", key)
		}
	}
	if loginHeaders.Get("Activityid") != "sign_in_3" {
		t.Errorf("tyrzLogin 缺少 activityid: %q", loginHeaders.Get("Activityid"))
	}
	if !strings.Contains(client.PortalURL(), "token=sso-1") {
		t.Errorf("登录后 PortalURL 应带上最新票据: %q", client.PortalURL())
	}
}

func TestLoginReportsExpiredCredential(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		_, _ = w.Write([]byte(`{"success":false,"code":"05050006","message":"token invalid"}`))
	}))
	defer server.Close()
	client := testClient(t, Endpoints{SpecToken: server.URL})
	_, err := client.Login(context.Background(), "Basic "+base64.StdEncoding.EncodeToString([]byte("mobile:13800138000:tk")), "13800138000")
	if !errors.Is(err, ErrCredentialExpired) {
		t.Fatalf("凭据失效必须可被识别，得到 %v", err)
	}
	if calls != 1 {
		t.Fatalf("凭据失效不应重试，实际请求 %d 次", calls)
	}
}

func TestLoginStopsOnUnavailableTicketChannel(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{
			name: "code=1010000500",
			body: `{"success":false,"code":"1010000500","message":"目标通道不可用"}`,
		},
		{
			name: "resultCode=05010048 且 code 未失败",
			body: `{"success":false,"code":"0","message":"票据未出","data":{"result":{"resultCode":"05010048","resultDesc":"票据未出"}}}`,
		},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls++
				_, _ = w.Write([]byte(item.body))
			}))
			defer server.Close()
			client := testClient(t, Endpoints{SpecToken: server.URL})
			_, err := client.Login(context.Background(), "Basic "+base64.StdEncoding.EncodeToString([]byte("mobile:13800138000:tk")), "13800138000")
			if !errors.Is(err, ErrTicketTargetUnavailable) {
				t.Fatalf("通道不可用必须可被识别，得到 %v", err)
			}
			if errors.Is(err, ErrCredentialExpired) {
				t.Fatal("通道不可用不能被当成凭据失效")
			}
			if calls != 1 {
				t.Fatalf("通道不可用不应重试，实际请求 %d 次", calls)
			}
		})
	}
}

func TestRefreshAuthorization(t *testing.T) {
	newToken := "refreshed-token"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/refresh":
			body, _ := io.ReadAll(r.Body)
			plain, err := decryptAppRefresh(string(body))
			if err != nil {
				t.Errorf("刷新请求体不是可解密的密文: %v", err)
			}
			if !strings.Contains(plain, `"clientType":"414"`) {
				t.Errorf("刷新请求明文不对: %q", plain)
			}
			if ct := r.Header.Get("Content-Type"); !strings.Contains(ct, "application/json") {
				t.Errorf("刷新请求 Content-Type 不对: %q", ct)
			}
			payload, _ := json.Marshal(map[string]any{
				"success": true,
				"code":    "0000",
				"data":    map[string]any{"token": newToken},
			})
			encrypted, err := encryptAppRefresh(string(payload))
			if err != nil {
				t.Fatalf("构造响应失败: %v", err)
			}
			_, _ = w.Write([]byte(`"` + encrypted + `"`))
		case "/specToken":
			_, _ = w.Write([]byte(`{"success":true,"code":"0000","data":{"token":"sso-9"}}`))
		default:
			t.Errorf("未预期的路径: %s", r.URL.Path)
		}
	}))
	defer server.Close()

	client := testClient(t, Endpoints{AppRefresh: server.URL + "/refresh", SpecToken: server.URL + "/specToken"})
	result, err := client.RefreshAuthorization(context.Background(),
		"Basic "+base64.StdEncoding.EncodeToString([]byte("mobile:13800138000:old")), "13800138000", "domain-1")
	if err != nil {
		t.Fatalf("刷新失败: %v", err)
	}
	if result.Token != newToken || result.SSOToken != "sso-9" || result.Phone != "13800138000" {
		t.Fatalf("刷新结果不对: %+v", result)
	}
	parsed, err := ParseAuthorization(result.Authorization)
	if err != nil || parsed.Token != newToken {
		t.Fatalf("刷新后的 authorization 不可解析: %v %+v", err, parsed)
	}
}

func TestRefreshAuthorizationRejectsBadPayload(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`"bm90LWEtY2lwaGVydGV4dA=="`))
	}))
	defer server.Close()
	client := testClient(t, Endpoints{AppRefresh: server.URL})
	if _, err := client.RefreshAuthorization(context.Background(),
		"Basic "+base64.StdEncoding.EncodeToString([]byte("mobile:13800138000:old")), "13800138000", ""); err == nil {
		t.Fatal("无法解密的响应必须报错")
	}
}

func TestAppRefreshEncryptDecryptRoundTrip(t *testing.T) {
	encrypted, err := encryptAppRefresh(`{"clientType":"414"}`)
	if err != nil {
		t.Fatalf("加密失败: %v", err)
	}
	plain, err := decryptAppRefresh(encrypted)
	if err != nil || plain != `{"clientType":"414"}` {
		t.Fatalf("解密失败: %v %q", err, plain)
	}
	raw, _ := base64.StdEncoding.DecodeString(encrypted)
	if len(raw) < aes.BlockSize*2 || len(raw)%aes.BlockSize != 0 {
		t.Fatalf("密文结构不对: %d 字节", len(raw))
	}
	// 篡改密文必须解不出来，而不是静默返回半截明文。
	raw[len(raw)-1] ^= 0xff
	if _, err := decryptAppRefresh(base64.StdEncoding.EncodeToString(raw)); err == nil {
		t.Fatal("篡改后的密文必须报错")
	}
}

func TestEnsureBasicAuthAndGenerateAuthorization(t *testing.T) {
	if got := ensureBasicAuth(" Basic abc "); got != "Basic abc" {
		t.Errorf("ensureBasicAuth 归一化失败: %q", got)
	}
	if got := ensureBasicAuth("abc"); got != "Basic abc" {
		t.Errorf("ensureBasicAuth 应补前缀: %q", got)
	}
	if got := ensureBasicAuth(""); got != "" {
		t.Errorf("空值应保持空: %q", got)
	}
	auth := generateAuthorization("tk", "13800138000", "mobile")
	creds, err := ParseAuthorization(auth)
	if err != nil || creds.Token != "tk" || creds.Phone != "13800138000" || creds.Platform != "mobile" {
		t.Fatalf("生成/解析不一致: %v %+v", err, creds)
	}
}
