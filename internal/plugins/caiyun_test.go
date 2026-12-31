package plugins

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tfcloud/internal/caiyun"
	"tfcloud/internal/sign"
)

// caiyunTestJWT 造一个可解析的 JWT（只需要 payload 里的 exp/sub）。
func caiyunTestJWT(exp time.Time) string {
	encode := func(v any) string {
		raw, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	return encode(map[string]string{"alg": "none"}) + "." +
		encode(map[string]any{"exp": exp.Unix(), "sub": map[string]any{"userDomainId": "d1"}}) + ".sig"
}

func caiyunTestAuthorization(phone, token string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte("mobile:"+phone+":"+token))
}

// caiyunHarness 把插件指向 httptest 服务，同时保留真实的分支逻辑。
func caiyunHarness(t *testing.T, handler http.Handler) *Caiyun {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	ep := caiyun.Endpoints{
		DeviceProfile: server.URL + "/deviceprofile",
		SpecToken:     server.URL + "/specToken",
		TyrzLogin:     server.URL + "/tyrzLogin",
		ServerTime:    server.URL + "/timestamp",
		AppRefresh:    server.URL + "/refresh",
		MobileMarket:  server.URL + "/ycloud",
		Portal:        server.URL + "/portal/mobilecloud/index.html",
		Journaling:    server.URL + "/ycloud/visitlog/journaling",
	}
	return &Caiyun{dial: func(map[string]any) (*caiyun.Client, error) {
		client := caiyun.NewClient(
			caiyun.WithEndpoints(ep),
			caiyun.WithAllowPrivateEndpoints(),
			caiyun.WithRetryPolicy(0, 0),
			caiyun.WithDeviceIdentity(caiyun.DeviceIdentity{
				DeviceID:  "BCFF2BBA6881DD8E4971803C63DDB5E4",
				SMID:      "smid-test",
				UserAgent: "caiyun-test-agent",
				Profile:   caiyun.DeviceModel{Brand: "realme", Model: "RMX5060", Android: "15", Resolution: "1264X2592"},
			}),
		)
		return client, nil
	}}
}

func caiyunCreds(t *testing.T, extra map[string]any) map[string]any {
	t.Helper()
	creds := map[string]any{
		"authorization": caiyunTestAuthorization("13800138000", "tk"),
		"jwt_token":     caiyunTestJWT(time.Now().Add(2 * time.Hour)),
		"device_id":     "BCFF2BBA6881DD8E4971803C63DDB5E4",
	}
	for k, v := range extra {
		creds[k] = v
	}
	return creds
}

func TestCaiyunMetadata(t *testing.T) {
	plugin := NewCaiyun(sign.NewHTTPWithPrivateEndpoints())
	meta := plugin.Metadata()
	if meta.Code != "caiyun" || meta.Name != "移动云盘" || meta.Status != "ready" {
		t.Fatalf("插件元数据不对: %+v", meta)
	}
	if actions := plugin.SupportedActions(); len(actions) != 1 || actions[0] != "daily_sign" {
		t.Fatalf("动作列表应仅含 daily_sign: %v", actions)
	}
	rules := plugin.CredentialRules()
	if len(rules) != 3 || rules[0].Key != "authorization" || !rules[0].Required {
		t.Fatalf("凭据规则不对: %+v", rules)
	}
}

func TestCaiyunExecuteSignsIn(t *testing.T) {
	var infoCalls, startCalls int32
	plugin := caiyunHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/portal/"):
			_, _ = w.Write([]byte("<html></html>"))
		case strings.HasSuffix(r.URL.Path, "/visitlog/journaling"):
			_, _ = w.Write([]byte(`{"code":0}`))
		case strings.HasSuffix(r.URL.Path, "/signin/page/infoV3"):
			if atomic.AddInt32(&infoCalls, 1) == 1 {
				_, _ = w.Write([]byte(`{"code":0,"success":true,"result":{"todaySignIn":false,"total":100,"toReceive":1}}`))
				return
			}
			_, _ = w.Write([]byte(`{"code":0,"success":true,"result":{"todaySignIn":true,"total":110,"toReceive":1}}`))
		case strings.HasSuffix(r.URL.Path, "/signin/page/startSignIn"):
			atomic.AddInt32(&startCalls, 1)
			_, _ = w.Write([]byte(`{"code":0,"success":true,"result":{"todaySignIn":true,"signInPoints":10,"total":110}}`))
		default:
			t.Errorf("未预期请求: %s", r.URL.Path)
		}
	}))

	result, err := plugin.Execute(context.Background(), &sign.Context{
		Action:      "daily_sign",
		Credentials: caiyunCreds(t, nil),
		Settings:    caiyunSignOnly(),
	})
	if err != nil {
		t.Fatalf("执行失败: %v", err)
	}
	if result.Status != "succeeded" || len(result.Records) != 1 {
		t.Fatalf("结果状态不对: %+v", result)
	}
	record := result.Records[0]
	if record.Status != "succeeded" || record.Code != "0" {
		t.Fatalf("记录状态不对: %+v", record)
	}
	if record.Rewards["cloud_gained"] != 10 || record.Rewards["cloud_total"] != 110 {
		t.Fatalf("奖励解析不对: %v", record.Rewards)
	}
	if !strings.Contains(record.Message, "获得 10 云朵") || !strings.Contains(record.Message, "110") {
		t.Fatalf("文案缺少关键信息: %s", record.Message)
	}
	if got := atomic.LoadInt32(&startCalls); got != 1 {
		t.Fatalf("startSignIn 应只调用一次，实际 %d", got)
	}
	if got := atomic.LoadInt32(&infoCalls); got != 2 {
		t.Fatalf("签到前后各读一次状态，实际 %d 次", got)
	}
	if record.TargetID == "" || record.TargetID == "13800138000" {
		t.Fatalf("外部 ID 不应是明文手机号: %q", record.TargetID)
	}
}

func TestCaiyunExecuteAlreadySigned(t *testing.T) {
	var startCalls int32
	plugin := caiyunHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/portal/"):
			_, _ = w.Write([]byte("ok"))
		case strings.HasSuffix(r.URL.Path, "/visitlog/journaling"):
			_, _ = w.Write([]byte(`{"code":0}`))
		case strings.HasSuffix(r.URL.Path, "/signin/page/infoV3"):
			_, _ = w.Write([]byte(`{"code":0,"success":true,"result":{"todaySignIn":true,"total":88}}`))
		case strings.HasSuffix(r.URL.Path, "/signin/page/startSignIn"):
			atomic.AddInt32(&startCalls, 1)
		}
	}))

	result, err := plugin.Execute(context.Background(), &sign.Context{
		Action:      "daily_sign",
		Credentials: caiyunCreds(t, nil),
		Settings:    caiyunSignOnly(),
	})
	if err != nil {
		t.Fatalf("执行失败: %v", err)
	}
	if result.Status != "succeeded" {
		t.Fatalf("已签到也算成功: %+v", result)
	}
	record := result.Records[0]
	if record.Status != "already_done" {
		t.Fatalf("应标记 already_done: %+v", record)
	}
	if record.Rewards["cloud_total"] != 88 || record.Rewards["cloud_gained"] != 0 {
		t.Fatalf("已签到的奖励字段不对: %v", record.Rewards)
	}
	if got := atomic.LoadInt32(&startCalls); got != 0 {
		t.Fatalf("已签到不应再调用 startSignIn，实际 %d", got)
	}
}

// TestCaiyunExecuteRecheckAfterStartFailure 覆盖「结果不明」：变更类请求失败后必须回读状态。
func TestCaiyunExecuteRecheckAfterStartFailure(t *testing.T) {
	var infoCalls int32
	plugin := caiyunHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/portal/"):
			_, _ = w.Write([]byte("ok"))
		case strings.HasSuffix(r.URL.Path, "/visitlog/journaling"):
			_, _ = w.Write([]byte(`{"code":0}`))
		case strings.HasSuffix(r.URL.Path, "/signin/page/infoV3"):
			if atomic.AddInt32(&infoCalls, 1) == 1 {
				_, _ = w.Write([]byte(`{"code":0,"success":true,"result":{"todaySignIn":false,"total":50}}`))
				return
			}
			_, _ = w.Write([]byte(`{"code":0,"success":true,"result":{"todaySignIn":true,"signInPoints":3,"total":53}}`))
		case strings.HasSuffix(r.URL.Path, "/signin/page/startSignIn"):
			w.WriteHeader(http.StatusGatewayTimeout)
		}
	}))

	result, err := plugin.Execute(context.Background(), &sign.Context{
		Action:      "daily_sign",
		Credentials: caiyunCreds(t, nil),
		Settings:    caiyunSignOnly(),
	})
	if err != nil {
		t.Fatalf("执行失败: %v", err)
	}
	record := result.Records[0]
	if record.Status != "succeeded" || !strings.Contains(record.Message, "回读确认") {
		t.Fatalf("超时后应回读确认为成功: %+v", record)
	}
	if record.Rewards["cloud_gained"] != 3 {
		t.Fatalf("回读后的收益不对: %v", record.Rewards)
	}
}

func TestCaiyunExecuteRiskControl(t *testing.T) {
	plugin := caiyunHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/portal/"):
			_, _ = w.Write([]byte("ok"))
		case strings.HasSuffix(r.URL.Path, "/visitlog/journaling"):
			_, _ = w.Write([]byte(`{"code":0}`))
		case strings.HasSuffix(r.URL.Path, "/signin/page/infoV3"):
			_, _ = w.Write([]byte(`{"code":0,"success":true,"result":{"todaySignIn":false,"total":10}}`))
		case strings.HasSuffix(r.URL.Path, "/signin/page/startSignIn"):
			_, _ = w.Write([]byte(`{"code":2001,"msg":"设备环境异常，请完成验证"}`))
		}
	}))

	result, err := plugin.Execute(context.Background(), &sign.Context{
		Action:      "daily_sign",
		Credentials: caiyunCreds(t, nil),
		Settings:    caiyunSignOnly(),
	})
	if err != nil {
		t.Fatalf("执行失败: %v", err)
	}
	record := result.Records[0]
	if record.Status != "failed" || record.Code != "CAIYUN_RISK_CONTROL" {
		t.Fatalf("风控响应应映射为独立错误码: %+v", record)
	}
	if !strings.Contains(record.Message, "手机 App") {
		t.Fatalf("风控提示应给出可操作建议: %s", record.Message)
	}
}

func TestCaiyunValidateAccountRegistersDevice(t *testing.T) {
	var deviceCalls int32
	var clientInfo, deviceInfo string
	plugin := caiyunHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/deviceprofile"):
			atomic.AddInt32(&deviceCalls, 1)
			_, _ = w.Write([]byte(`{"code":1100,"detail":{"deviceId":"live-device"}}`))
		case strings.HasSuffix(r.URL.Path, "/signin/page/infoV3"):
			clientInfo = r.Header.Get("X-Yun-Client-Info")
			deviceInfo = r.Header.Get("X-DeviceInfo")
			_, _ = w.Write([]byte(`{"code":0,"success":true,"result":{"todaySignIn":true,"total":321,"toReceive":2,"nextMonthGet":9}}`))
		default:
			t.Errorf("未预期请求: %s", r.URL.Path)
		}
	}))

	creds := caiyunCreds(t, nil)
	delete(creds, "device_id")
	profile, patch, err := plugin.ValidateAccountWithRefresh(context.Background(), creds)
	if err != nil {
		t.Fatalf("校验失败: %v", err)
	}
	if atomic.LoadInt32(&deviceCalls) != 1 {
		t.Fatalf("未注册设备指纹，实际 %d 次", deviceCalls)
	}
	if !strings.Contains(profile.DisplayName, "138****8000") {
		t.Fatalf("展示名应脱敏手机号: %q", profile.DisplayName)
	}
	if len(profile.ExternalID) != 24 {
		t.Fatalf("外部 ID 应为 24 位摘要: %q", profile.ExternalID)
	}
	if profile.Extra["cloud_total"] != 321 || profile.Extra["today_signed"] != true {
		t.Fatalf("资料字段不对: %v", profile.Extra)
	}
	if device, _ := patch["device_id"].(string); !strings.HasPrefix(device, "B") {
		t.Fatalf("回写的 deviceId 应带 B 前缀: %v", patch["device_id"])
	}
	if patch["smid"] == "" || patch["smid"] == nil {
		t.Fatalf("回写应包含 smid: %v", patch)
	}
	for _, want := range []string{"realme", "RMX5060", "android 15"} {
		if !strings.Contains(clientInfo, want) {
			t.Fatalf("设备注册后 clientInfo 丢失机型字段 %q: %s", want, clientInfo)
		}
	}
	if deviceInfo != clientInfo {
		t.Fatalf("x-DeviceInfo 应与 clientInfo 同源: %q != %q", deviceInfo, clientInfo)
	}
}

func TestCaiyunValidateAccountKeepsExistingDevice(t *testing.T) {
	var deviceCalls int32
	plugin := caiyunHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/deviceprofile") {
			atomic.AddInt32(&deviceCalls, 1)
		}
		_, _ = w.Write([]byte(`{"code":0,"success":true,"result":{"todaySignIn":false,"total":1}}`))
	}))
	_, patch, err := plugin.ValidateAccountWithRefresh(context.Background(), caiyunCreds(t, nil))
	if err != nil {
		t.Fatalf("校验失败: %v", err)
	}
	if atomic.LoadInt32(&deviceCalls) != 0 {
		t.Fatal("已有 device_id 时不应重复注册设备")
	}
	if patch != nil {
		t.Fatalf("没有任何刷新时不应回写凭据: %v", patch)
	}
}

func TestCaiyunMissingAuthorization(t *testing.T) {
	plugin := NewCaiyun(sign.NewHTTPWithPrivateEndpoints())
	_, err := plugin.Execute(context.Background(), &sign.Context{Action: "daily_sign", Credentials: map[string]any{}})
	if err == nil {
		t.Fatal("缺少 authorization 必须报错")
	}
	apiErr, ok := err.(*sign.Error)
	if !ok || apiErr.Code != "PLUGIN_CREDENTIAL_INVALID" {
		t.Fatalf("错误码不对: %#v", err)
	}
}

func TestCaiyunExpiredCredentialMapsToExpired(t *testing.T) {
	plugin := caiyunHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/specToken"):
			_, _ = w.Write([]byte(`{"success":false,"code":"05050006"}`))
		case strings.HasSuffix(r.URL.Path, "/refresh"):
			w.WriteHeader(http.StatusUnauthorized)
		default:
			t.Errorf("未预期请求: %s", r.URL.Path)
		}
	}))
	creds := caiyunCreds(t, nil)
	delete(creds, "jwt_token")
	_, err := plugin.Execute(context.Background(), &sign.Context{Action: "daily_sign", Credentials: creds})
	apiErr, ok := err.(*sign.Error)
	if !ok || apiErr.Code != "PLUGIN_CREDENTIAL_EXPIRED" {
		t.Fatalf("凭据失效应返回 PLUGIN_CREDENTIAL_EXPIRED，得到 %#v", err)
	}
}

// TestCaiyunRefreshesAuthorization 覆盖「旧 authorization 换不出票 → APP 刷新 → 重试」。
func TestCaiyunRefreshesAuthorization(t *testing.T) {
	var specCalls int32
	var refreshBody string
	plugin := caiyunHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/specToken"):
			if atomic.AddInt32(&specCalls, 1) == 1 {
				_, _ = w.Write([]byte(`{"success":false,"code":"05050006"}`))
				return
			}
			_, _ = w.Write([]byte(`{"success":true,"code":"0000","data":{"token":"sso-new"}}`))
		case strings.HasSuffix(r.URL.Path, "/refresh"):
			raw, _ := io.ReadAll(r.Body)
			refreshBody = string(raw)
			payload, _ := json.Marshal(map[string]any{
				"success": true,
				"data":    map[string]any{"token": "fresh-token"},
			})
			encrypted, err := caiyunAppRefreshEncrypt(payload)
			if err != nil {
				t.Errorf("构造刷新响应失败: %v", err)
			}
			_, _ = w.Write([]byte(`"` + encrypted + `"`))
		case strings.HasSuffix(r.URL.Path, "/tyrzLogin"):
			_, _ = w.Write([]byte(`{"code":0,"result":{"token":"` + caiyunTestJWT(time.Now().Add(time.Hour)) + `"}}`))
		case strings.HasSuffix(r.URL.Path, "/timestamp"):
			_, _ = w.Write([]byte(`{"code":0,"result":1700000000000}`))
		case strings.HasSuffix(r.URL.Path, "/signin/page/infoV3"):
			_, _ = w.Write([]byte(`{"code":0,"success":true,"result":{"todaySignIn":true,"total":7}}`))
		default:
			t.Errorf("未预期请求: %s", r.URL.Path)
		}
	}))

	creds := caiyunCreds(t, nil)
	delete(creds, "jwt_token")
	result, err := plugin.Execute(context.Background(), &sign.Context{
		Action:      "daily_sign",
		Credentials: creds,
		Settings:    caiyunSignOnlyNoWarmUp(),
	})
	if err != nil {
		t.Fatalf("执行失败: %v", err)
	}
	if refreshBody == "" {
		t.Fatal("应当走 APP 刷新通道")
	}
	auth, _ := result.Credentials["authorization"].(string)
	if !strings.Contains(auth, "Basic ") {
		t.Fatalf("刷新后的 authorization 未回写: %v", result.Credentials)
	}
	parsed, err := caiyun.ParseAuthorization(auth)
	if err != nil || parsed.Token != "fresh-token" {
		t.Fatalf("回写的 authorization 内容不对: %v %+v", err, parsed)
	}
}

func TestCaiyunRefreshLoginChannelUnavailableIsNotCredentialExpired(t *testing.T) {
	var specCalls int32
	plugin := caiyunHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/specToken"):
			switch atomic.AddInt32(&specCalls, 1) {
			case 1:
				_, _ = w.Write([]byte(`{"success":false,"code":"05050006"}`))
			case 2:
				_, _ = w.Write([]byte(`{"success":true,"code":"0000","data":{"token":"sso-refresh"}}`))
			default:
				_, _ = w.Write([]byte(`{"success":false,"code":"1010000500"}`))
			}
		case strings.HasSuffix(r.URL.Path, "/refresh"):
			payload, _ := json.Marshal(map[string]any{
				"success": true,
				"data":    map[string]any{"token": "fresh-token"},
			})
			encrypted, err := caiyunAppRefreshEncrypt(payload)
			if err != nil {
				t.Errorf("构造刷新响应失败: %v", err)
			}
			_, _ = w.Write([]byte(`"` + encrypted + `"`))
		default:
			t.Errorf("未预期请求: %s", r.URL.Path)
		}
	}))

	creds := caiyunCreds(t, nil)
	delete(creds, "jwt_token")
	_, err := plugin.Execute(context.Background(), &sign.Context{Action: "daily_sign", Credentials: creds})
	apiErr, ok := err.(*sign.Error)
	if !ok || apiErr.Code != "CAIYUN_CHANNEL_UNAVAILABLE" {
		t.Fatalf("刷新后通道不可用应返回 CAIYUN_CHANNEL_UNAVAILABLE，得到 %#v", err)
	}
	if got := atomic.LoadInt32(&specCalls); got != 3 {
		t.Fatalf("应经历初始出票、刷新校验、二次登录三次出票，实际 %d 次", got)
	}
}

// 同一手机号的两个独立账号依次刷新时，后一个不得复用前一个账号的
// 缓存 authorization；每个账号只能回写自己刷新得到的令牌。
func TestCaiyunRefreshDoesNotLeakAcrossAccounts(t *testing.T) {
	tokenOf := func(auth string) string {
		parsed, err := caiyun.ParseAuthorization(auth)
		if err != nil {
			return ""
		}
		return parsed.Token
	}
	plugin := caiyunHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := tokenOf(r.Header.Get("Authorization"))
		switch {
		case strings.HasSuffix(r.URL.Path, "/specToken"):
			if strings.HasPrefix(auth, "fresh-") {
				_, _ = w.Write([]byte(`{"success":true,"code":"0000","data":{"token":"sso-new"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"success":false,"code":"05050006"}`))
		case strings.HasSuffix(r.URL.Path, "/refresh"):
			if !strings.HasPrefix(auth, "tk") {
				t.Errorf("刷新请求应携带旧 authorization，得到 %q", auth)
			}
			payload, _ := json.Marshal(map[string]any{
				"success": true,
				"data":    map[string]any{"token": "fresh-" + auth},
			})
			encrypted, err := caiyunAppRefreshEncrypt(payload)
			if err != nil {
				t.Errorf("构造刷新响应失败: %v", err)
			}
			_, _ = w.Write([]byte(`"` + encrypted + `"`))
		case strings.HasSuffix(r.URL.Path, "/tyrzLogin"):
			_, _ = w.Write([]byte(`{"code":0,"result":{"token":"` + caiyunTestJWT(time.Now().Add(time.Hour)) + `"}}`))
		case strings.HasSuffix(r.URL.Path, "/timestamp"):
			_, _ = w.Write([]byte(`{"code":0,"result":1700000000000}`))
		case strings.HasSuffix(r.URL.Path, "/signin/page/infoV3"):
			_, _ = w.Write([]byte(`{"code":0,"success":true,"result":{"todaySignIn":true,"total":7}}`))
		default:
			t.Errorf("未预期请求: %s", r.URL.Path)
		}
	}))

	makeCreds := func(oldToken string) map[string]any {
		creds := caiyunCreds(t, nil)
		creds["authorization"] = caiyunTestAuthorization("13800138000", oldToken)
		delete(creds, "jwt_token")
		return creds
	}
	for _, oldToken := range []string{"tkA", "tkB"} {
		result, err := plugin.Execute(context.Background(), &sign.Context{
			Action:      "daily_sign",
			Credentials: makeCreds(oldToken),
			Settings:    caiyunSignOnlyNoWarmUp(),
		})
		if err != nil {
			t.Fatalf("%s 执行失败: %v", oldToken, err)
		}
		got, _ := result.Credentials["authorization"].(string)
		if token := tokenOf(got); token != "fresh-"+oldToken {
			t.Fatalf("%s 回写了其他账号的 authorization: got %q want %q", oldToken, token, "fresh-"+oldToken)
		}
	}
}

func TestCaiyunBusinessErrorMapping(t *testing.T) {
	cases := []struct {
		code, message, wantCode string
	}{
		{"05050006", "登录态失效", "PLUGIN_CREDENTIAL_EXPIRED"},
		{"1010010015", "登录态失效", "PLUGIN_CREDENTIAL_EXPIRED"},
		{"4006", "登录态失效", "CAIYUN_UPSTREAM_REJECTED"},
		{"90001", "未登录", "CAIYUN_UPSTREAM_REJECTED"},
		{"1001", "系统繁忙", "CAIYUN_UPSTREAM_REJECTED"},
		{"5000", "请完成滑块验证", "CAIYUN_RISK_CONTROL"},
	}
	for _, tc := range cases {
		err := caiyunBusinessError(tc.code, tc.message, "操作失败")
		apiErr, ok := err.(*sign.Error)
		if !ok {
			t.Fatalf("%s: 期望 *sign.Error，得到 %#v", tc.code, err)
		}
		if apiErr.Code != tc.wantCode {
			t.Errorf("code=%s 映射为 %s，期望 %s", tc.code, apiErr.Code, tc.wantCode)
		}
	}
	if !caiyunLooksLikeRiskControl("设备环境异常", "") {
		t.Error("应识别设备环境异常")
	}
	if caiyunLooksLikeRiskControl("签到成功", "0") {
		t.Error("正常文案不应判定为风控")
	}
}

func TestCaiyunMaskAndAccountID(t *testing.T) {
	if got := maskCaiyunPhone("13800138000"); got != "138****8000" {
		t.Fatalf("脱敏结果不对: %q", got)
	}
	if got := maskCaiyunPhone(""); got != "移动云盘账号" {
		t.Fatalf("空号码兜底不对: %q", got)
	}
	if got := maskCaiyunPhone("123456"); got != "12***56" {
		t.Fatalf("非手机号脱敏不对: %q", got)
	}
	first, second := caiyunAccountID("13800138000"), caiyunAccountID(" 13800138000 ")
	if first != second || len(first) != 24 {
		t.Fatalf("账号摘要应稳定且为 24 位: %q / %q", first, second)
	}
}

// caiyunAppRefreshEncrypt 复刻上游 APP refreshToken 请求/响应的 AES-192-CBC 封装，
// 用于构造一个「服务端」响应。密钥来自移动云盘客户端协议，非项目自有密钥。
func caiyunAppRefreshEncrypt(plaintext []byte) (string, error) {
	block, err := aes.NewCipher([]byte("2olBaQGYnEKoStYomsd1n7ax"))
	if err != nil {
		return "", err
	}
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return "", err
	}
	padding := aes.BlockSize - len(plaintext)%aes.BlockSize
	padded := make([]byte, len(plaintext)+padding)
	copy(padded, plaintext)
	for i := len(plaintext); i < len(padded); i++ {
		padded[i] = byte(padding)
	}
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, padded)
	return base64.StdEncoding.EncodeToString(append(iv, out...)), nil
}

// TestCaiyunExecuteAcceptedButNotSigned 覆盖「上游回 code=0 但今日状态未置位」。
// 上游自己的成功判据是 infoV3.todaySignIn（或日历当天标记），因此必须判失败，
// 否则漏签会被记成成功。
func TestCaiyunExecuteAcceptedButNotSigned(t *testing.T) {
	plugin := caiyunHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/portal/"):
			_, _ = w.Write([]byte("ok"))
		case strings.HasSuffix(r.URL.Path, "/visitlog/journaling"):
			_, _ = w.Write([]byte(`{"code":0}`))
		case strings.HasSuffix(r.URL.Path, "/signin/page/infoV3"):
			_, _ = w.Write([]byte(`{"code":0,"success":true,"result":{"todaySignIn":false,"total":100}}`))
		case strings.HasSuffix(r.URL.Path, "/signin/page/startSignIn"):
			_, _ = w.Write([]byte(`{"code":0,"success":true,"result":{"todaySignIn":false,"signInPoints":0,"total":100}}`))
		default:
			t.Errorf("未预期请求: %s", r.URL.Path)
		}
	}))

	result, err := plugin.Execute(context.Background(), &sign.Context{
		Action:      "daily_sign",
		Credentials: caiyunCreds(t, nil),
		Settings:    caiyunSignOnly(),
	})
	if err != nil {
		t.Fatalf("执行失败: %v", err)
	}
	if result.Status != "failed" {
		t.Fatalf("状态未置位应判失败: %+v", result)
	}
	record := result.Records[0]
	if record.Status != "failed" || !strings.Contains(record.Message, "签到未生效") {
		t.Fatalf("失败记录不对: %+v", record)
	}
	if result.ProfilePatch != nil {
		t.Fatalf("失败时不应回写 today_signed: %v", result.ProfilePatch)
	}
}

// TestCaiyunExecuteConfirmedByRecheck 覆盖「startSignIn 回包没带 todaySignIn，
// 但回读 infoV3 确认今日已签到」的情形，应算成功。
func TestCaiyunExecuteConfirmedByRecheck(t *testing.T) {
	var infoCalls int32
	plugin := caiyunHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/portal/"):
			_, _ = w.Write([]byte("ok"))
		case strings.HasSuffix(r.URL.Path, "/visitlog/journaling"):
			_, _ = w.Write([]byte(`{"code":0}`))
		case strings.HasSuffix(r.URL.Path, "/signin/page/infoV3"):
			if atomic.AddInt32(&infoCalls, 1) == 1 {
				_, _ = w.Write([]byte(`{"code":0,"success":true,"result":{"todaySignIn":false,"total":100}}`))
				return
			}
			_, _ = w.Write([]byte(`{"code":0,"success":true,"result":{"todaySignIn":true,"signInPoints":5,"total":105}}`))
		case strings.HasSuffix(r.URL.Path, "/signin/page/startSignIn"):
			_, _ = w.Write([]byte(`{"code":0,"success":true,"result":{"todaySignIn":false}}`))
		default:
			t.Errorf("未预期请求: %s", r.URL.Path)
		}
	}))

	result, err := plugin.Execute(context.Background(), &sign.Context{
		Action:      "daily_sign",
		Credentials: caiyunCreds(t, nil),
		Settings:    caiyunSignOnly(),
	})
	if err != nil {
		t.Fatalf("执行失败: %v", err)
	}
	if result.Status != "succeeded" {
		t.Fatalf("回读已签应算成功: %+v", result)
	}
	record := result.Records[0]
	if record.Status != "succeeded" || record.Rewards["cloud_total"] != 105 || record.Rewards["cloud_gained"] != 5 {
		t.Fatalf("回读确认后的记录不对: %+v", record)
	}
}

// TestCaiyunRefreshesAuthorizationBeforeExpiry 覆盖到期前 72 小时的主动轮换：
// 硬过期后 refreshToken 会被拒绝，必须提前换链。
func TestCaiyunRefreshesAuthorizationBeforeExpiry(t *testing.T) {
	var refreshCalls, specCalls int32
	plugin := caiyunHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/refresh"):
			atomic.AddInt32(&refreshCalls, 1)
			payload, _ := json.Marshal(map[string]any{
				"success": true,
				"data":    map[string]any{"token": "fresh-token"},
			})
			encrypted, err := caiyunAppRefreshEncrypt(payload)
			if err != nil {
				t.Errorf("构造刷新响应失败: %v", err)
			}
			_, _ = w.Write([]byte(`"` + encrypted + `"`))
		case strings.HasSuffix(r.URL.Path, "/specToken"):
			atomic.AddInt32(&specCalls, 1)
			_, _ = w.Write([]byte(`{"success":true,"code":"0000","data":{"token":"sso-new"}}`))
		case strings.HasSuffix(r.URL.Path, "/tyrzLogin"):
			_, _ = w.Write([]byte(`{"code":0,"result":{"token":"` + caiyunTestJWT(time.Now().Add(time.Hour)) + `"}}`))
		case strings.HasSuffix(r.URL.Path, "/timestamp"):
			_, _ = w.Write([]byte(`{"code":0,"result":1700000000000}`))
		case strings.HasSuffix(r.URL.Path, "/signin/page/infoV3"):
			_, _ = w.Write([]byte(`{"code":0,"success":true,"result":{"todaySignIn":true,"total":7}}`))
		default:
			t.Errorf("未预期请求: %s", r.URL.Path)
		}
	}))

	authorization := "Basic " + base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf(
		"mobile|13800138000|tk|f|f|%d", time.Now().Add(24*time.Hour).UnixMilli())))
	creds := map[string]any{
		"authorization": authorization,
		"device_id":     "BCFF2BBA6881DD8E4971803C63DDB5E4",
	}
	result, err := plugin.Execute(context.Background(), &sign.Context{
		Action:      "daily_sign",
		Credentials: creds,
		Settings:    caiyunSignOnlyNoWarmUp(),
	})
	if err != nil {
		t.Fatalf("执行失败: %v", err)
	}
	if got := atomic.LoadInt32(&refreshCalls); got != 1 {
		t.Fatalf("应提前刷新一次 authorization，实际 %d 次", got)
	}
	if got := atomic.LoadInt32(&specCalls); got != 2 {
		t.Fatalf("刷新校验与重新登录各出票一次，实际 %d 次", got)
	}
	if result.Credentials["authorization"] == nil {
		t.Fatal("刷新后的 authorization 未回写")
	}
}

// TestCaiyunReloginsWhenJWTRejected 覆盖缓存 JWT 仍有效但上游返回 90001：
// 不能把账号判成凭据过期，必须先重新登录再重试读签到状态。
func TestCaiyunReloginsWhenJWTRejected(t *testing.T) {
	var infoCalls, specCalls int32
	plugin := caiyunHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/signin/page/infoV3"):
			if atomic.AddInt32(&infoCalls, 1) == 1 {
				_, _ = w.Write([]byte(`{"code":90001,"success":false,"message":"未登录"}`))
				return
			}
			_, _ = w.Write([]byte(`{"code":0,"success":true,"result":{"todaySignIn":true,"total":7}}`))
		case strings.HasSuffix(r.URL.Path, "/specToken"):
			atomic.AddInt32(&specCalls, 1)
			_, _ = w.Write([]byte(`{"success":true,"code":"0000","data":{"token":"sso-new"}}`))
		case strings.HasSuffix(r.URL.Path, "/tyrzLogin"):
			_, _ = w.Write([]byte(`{"code":0,"result":{"token":"` + caiyunTestJWT(time.Now().Add(time.Hour)) + `"}}`))
		case strings.HasSuffix(r.URL.Path, "/timestamp"):
			_, _ = w.Write([]byte(`{"code":0,"result":1700000000000}`))
		default:
			t.Errorf("未预期请求: %s", r.URL.Path)
		}
	}))

	creds := caiyunCreds(t, nil)
	if _, err := plugin.Execute(context.Background(), &sign.Context{
		Action:      "daily_sign",
		Credentials: creds,
		Settings:    caiyunSignOnlyNoWarmUp(),
	}); err != nil {
		t.Fatalf("执行失败: %v", err)
	}
	if got := atomic.LoadInt32(&infoCalls); got != 2 {
		t.Fatalf("90001 后应重新登录并重读一次，实际读 %d 次", got)
	}
	if got := atomic.LoadInt32(&specCalls); got != 1 {
		t.Fatalf("应重新出票一次，实际 %d 次", got)
	}
}

// TestCaiyunFallbackDeviceIDPersists 覆盖设备注册失败后的降级身份：
// 降级 ID 必须回写且标记为未注册，下一次运行继续尝试注册；成功后恢复可信状态。
func TestCaiyunFallbackDeviceIDPersists(t *testing.T) {
	var deviceCalls int32
	plugin := caiyunHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/deviceprofile"):
			if atomic.AddInt32(&deviceCalls, 1) == 1 {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_, _ = w.Write([]byte(`{"code":1100,"detail":{"deviceId":"recovered-device"}}`))
		case strings.HasSuffix(r.URL.Path, "/signin/page/infoV3"):
			_, _ = w.Write([]byte(`{"code":0,"success":true,"result":{"todaySignIn":true,"total":7}}`))
		default:
			t.Errorf("未预期请求: %s", r.URL.Path)
		}
	}))
	creds := map[string]any{
		"authorization": caiyunTestAuthorization("13800138000", "tk"),
		"jwt_token":     caiyunTestJWT(time.Now().Add(time.Hour)),
	}
	result, err := plugin.Execute(context.Background(), &sign.Context{
		Action:      "daily_sign",
		Credentials: creds,
		Settings:    caiyunSignOnlyNoWarmUp(),
	})
	if err != nil {
		t.Fatalf("首次执行失败: %v", err)
	}
	deviceID, _ := result.Credentials["device_id"].(string)
	if strings.TrimSpace(deviceID) == "" {
		t.Fatalf("设备注册失败后应回写降级 device_id: %v", result.Credentials)
	}
	if result.Credentials["device_registered"] != false {
		t.Fatalf("降级设备必须标记为未注册: %v", result.Credentials)
	}
	merged := map[string]any{}
	for k, v := range creds {
		merged[k] = v
	}
	for k, v := range result.Credentials {
		merged[k] = v
	}
	recovered, err := plugin.Execute(context.Background(), &sign.Context{
		Action:      "daily_sign",
		Credentials: merged,
		Settings:    caiyunSignOnlyNoWarmUp(),
	})
	if err != nil {
		t.Fatalf("第二次执行失败: %v", err)
	}
	if got := atomic.LoadInt32(&deviceCalls); got != 2 {
		t.Fatalf("降级设备应在下次运行重新注册，实际注册 %d 次", got)
	}
	if recovered.Credentials["device_registered"] != true {
		t.Fatalf("注册成功后应标记为可信设备: %v", recovered.Credentials)
	}
	if got, _ := recovered.Credentials["device_id"].(string); got == deviceID {
		t.Fatalf("注册成功应切换到服务端设备 ID，实际仍为 %q", got)
	}
}

// TestCaiyunRefreshSendsUserDomain 覆盖 APP 续期请求头 x-yun-uni：
// 上游用它识别租户，值取自既存 JWT 的 sub.userDomainId；缺失时降级为空。
func TestCaiyunRefreshSendsUserDomain(t *testing.T) {
	var specCalls int32
	var uniHeader string
	plugin := caiyunHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/specToken"):
			if atomic.AddInt32(&specCalls, 1) == 1 {
				_, _ = w.Write([]byte(`{"success":false,"code":"05050006"}`))
				return
			}
			_, _ = w.Write([]byte(`{"success":true,"code":"0000","data":{"token":"sso-new"}}`))
		case strings.HasSuffix(r.URL.Path, "/refresh"):
			uniHeader = r.Header.Get("x-yun-uni")
			payload, _ := json.Marshal(map[string]any{
				"success": true,
				"data":    map[string]any{"token": "fresh-token"},
			})
			encrypted, err := caiyunAppRefreshEncrypt(payload)
			if err != nil {
				t.Errorf("构造刷新响应失败: %v", err)
			}
			_, _ = w.Write([]byte(`"` + encrypted + `"`))
		case strings.HasSuffix(r.URL.Path, "/tyrzLogin"):
			_, _ = w.Write([]byte(`{"code":0,"result":{"token":"` + caiyunTestJWT(time.Now().Add(time.Hour)) + `"}}`))
		case strings.HasSuffix(r.URL.Path, "/timestamp"):
			_, _ = w.Write([]byte(`{"code":0,"result":1700000000000}`))
		case strings.HasSuffix(r.URL.Path, "/signin/page/infoV3"):
			_, _ = w.Write([]byte(`{"code":0,"success":true,"result":{"todaySignIn":true,"total":7}}`))
		default:
			t.Errorf("未预期请求: %s", r.URL.Path)
		}
	}))

	// 既存 JWT 只剩 1 分钟有效期：bootstrapLogin 会重新登录，失败后走 APP 续期，
	// 此时 userDomainId 应该从这条（已过期但仍可解析的）JWT 里取出来。
	creds := caiyunCreds(t, map[string]any{
		"jwt_token": caiyunTestJWT(time.Now().Add(time.Minute)),
	})
	if _, err := plugin.Execute(context.Background(), &sign.Context{
		Action:      "daily_sign",
		Credentials: creds,
		Settings:    caiyunSignOnlyNoWarmUp(),
	}); err != nil {
		t.Fatalf("执行失败: %v", err)
	}
	if uniHeader != "d1" {
		t.Fatalf("x-yun-uni 应取 JWT 里的租户号，实际 %q", uniHeader)
	}
}

// ---------- 入账环节（领云朵 + 任务表） ----------

// caiyunSignOnly 只跑签到本体：把「入账」两段关掉，老用例不被新请求打断。
func caiyunSignOnly() map[string]any {
	return map[string]any{"caiyun_delay_ms": 0, "caiyun_claim": false, "caiyun_tasks": false}
}

func caiyunSignOnlyNoWarmUp() map[string]any {
	settings := caiyunSignOnly()
	settings["caiyun_warmup"] = false
	return settings
}

// caiyunFullFlow 是带状态的「云朵中心」：签到、领云朵、任务表都能走通，
// 用来验证插件把三段串起来之后的状态与文案。
type caiyunFullFlow struct {
	mu          sync.Mutex
	todaySignIn bool
	total       int
	pending     []map[string]any // infoV3.receiveList
	claimFail   string           // 非空时 receiveV3 直接回这个包
	taskMarket  string           // 留空表示没有任务
	taskDone    bool
	claims      int
	clicks      int
	tasks       []string
	// taskReward>0 时，任务完成会往待领列表里放一格云朵，用来验证「任务后二次回收」。
	taskReward    int
	rewardGranted bool
}

func (f *caiyunFullFlow) infoBody() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	list, _ := json.Marshal(f.pending)
	if len(f.pending) == 0 {
		list = []byte("[]")
	}
	return fmt.Sprintf(`{"code":0,"success":true,"result":{"todaySignIn":%t,"signInPoints":10,"total":%d,"toReceive":%d,"receiveList":%s}}`,
		f.todaySignIn, f.total, f.pendingClouds(), list)
}

// pendingClouds 调用方需已持有锁。
func (f *caiyunFullFlow) pendingClouds() int {
	sum := 0
	for _, item := range f.pending {
		if value, ok := item["cloudNum"].(int); ok {
			sum += value
		}
	}
	return sum
}

func (f *caiyunFullFlow) taskBody(market string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if market != f.taskMarket || len(f.tasks) == 0 {
		return `{"code":0,"success":true,"result":[]}`
	}
	// 点击之后服务端把任务置为完成：验证插件确实按回读结果判定。
	if f.taskDone {
		return `{"code":0,"success":true,"result":[{"id":409,"name":"从固定入口访问云朵中心","currstep":2,"process":100,"state":"FINISH","stepTypeSet":["click","finish"]}]}`
	}
	return `{"code":0,"success":true,"result":[` + strings.Join(f.tasks, ",") + `]}`
}

func caiyunFlowPlugin(t *testing.T, flow *caiyunFullFlow) *Caiyun {
	t.Helper()
	return caiyunHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/portal/"):
			_, _ = w.Write([]byte("<html></html>"))
		case strings.HasSuffix(r.URL.Path, "/visitlog/journaling"):
			_, _ = w.Write([]byte(`{"code":0}`))
		case strings.HasSuffix(r.URL.Path, "/signin/page/infoV3"):
			_, _ = w.Write([]byte(flow.infoBody()))
		case strings.HasSuffix(r.URL.Path, "/signin/page/startSignIn"):
			flow.mu.Lock()
			flow.todaySignIn = true
			flow.total += 10
			flow.mu.Unlock()
			_, _ = w.Write([]byte(`{"code":0,"success":true,"result":{"todaySignIn":true,"signInPoints":10}}`))
		case strings.HasSuffix(r.URL.Path, "/signin/page/doTaskPost"):
			_, _ = w.Write([]byte(`{"code":0,"success":true}`))
		case strings.HasSuffix(r.URL.Path, "/signin/task/taskListV2"):
			// 临时活动组固定为空：这条用例只关心 V3 主表。
			_, _ = w.Write([]byte(`{"code":0,"success":true,"result":{"beiyong1":[]}}`))
		case strings.HasSuffix(r.URL.Path, "/signin/page/receiveV3"):
			raw, _ := io.ReadAll(r.Body)
			var body map[string]any
			_ = json.Unmarshal(raw, &body)
			flow.mu.Lock()
			flow.claims++
			if flow.claimFail != "" {
				reply := flow.claimFail
				flow.mu.Unlock()
				_, _ = w.Write([]byte(reply))
				return
			}
			target, _ := body["cloudId"].(float64)
			amount := 0
			kept := flow.pending[:0]
			for _, item := range flow.pending {
				if id, _ := item["recordId"].(int64); int64(target) == id {
					amount, _ = item["cloudNum"].(int)
					continue
				}
				kept = append(kept, item)
			}
			flow.pending = kept
			flow.total += amount
			total := flow.total
			flow.mu.Unlock()
			_, _ = w.Write([]byte(fmt.Sprintf(`{"code":0,"success":true,"result":{"receive":%d,"total":%d}}`, amount, total)))
		case strings.HasSuffix(r.URL.Path, "/signin/task/taskListV3"):
			raw, _ := io.ReadAll(r.Body)
			var body map[string]any
			_ = json.Unmarshal(raw, &body)
			market, _ := body["marketname"].(string)
			_, _ = w.Write([]byte(flow.taskBody(market)))
		case strings.HasSuffix(r.URL.Path, "/signin/task/click"):
			flow.mu.Lock()
			flow.clicks++
			if flow.taskMarket != "" {
				flow.taskDone = true
				if flow.taskReward > 0 && !flow.rewardGranted {
					flow.pending = append(flow.pending, map[string]any{"recordId": int64(222), "cloudNum": flow.taskReward, "cloudType": 0})
					flow.rewardGranted = true
				}
			}
			flow.mu.Unlock()
			_, _ = w.Write([]byte(`{"code":0,"success":true}`))
		case strings.HasSuffix(r.URL.Path, "/signin/page/receiveTask"):
			_, _ = w.Write([]byte(`{"code":0,"success":true}`))
		default:
			t.Errorf("未预期请求: %s", r.URL.Path)
		}
	}))
}

func TestCaiyunClaimsCloudAfterSignIn(t *testing.T) {
	flow := &caiyunFullFlow{
		total:   100,
		pending: []map[string]any{{"recordId": int64(111), "cloudNum": 15, "cloudType": 0}},
	}
	plugin := caiyunFlowPlugin(t, flow)

	result, err := plugin.Execute(context.Background(), &sign.Context{
		Action:      "daily_sign",
		Credentials: caiyunCreds(t, nil),
		Settings:    map[string]any{"caiyun_delay_ms": 0, "caiyun_tasks": false},
	})
	if err != nil {
		t.Fatalf("执行失败: %v", err)
	}
	if result.Status != "succeeded" {
		t.Fatalf("签到成功即应成功: %+v", result)
	}
	if flow.claims != 1 {
		t.Fatalf("签到后应自动领云朵一次，实际 %d 次", flow.claims)
	}
	record := result.Records[0]
	if !strings.Contains(record.Message, "领取 15 云朵（1 项）") {
		t.Fatalf("消息应包含领取结果: %s", record.Message)
	}
	if got, _ := record.Rewards["cloud_total"].(int); got != 125 {
		t.Fatalf("领取后余额应回写为 125，实际 %v", record.Rewards["cloud_total"])
	}
	if got := result.ProfilePatch["cloud_total"]; got != 125 {
		t.Fatalf("资料里的余额也应是领取后的值: %v", got)
	}
	if got, _ := result.Summary["claimed"].(int); got != 15 {
		t.Fatalf("执行摘要应带领取数量: %v", result.Summary["claimed"])
	}
}

func TestCaiyunSkipsClaimWhenDeviceRegistrationFails(t *testing.T) {
	var infoCalls, claims int32
	plugin := caiyunHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/deviceprofile"):
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"code":500,"msg":"deviceprofile unavailable"}`))
		case strings.HasSuffix(r.URL.Path, "/signin/page/infoV3"):
			if atomic.AddInt32(&infoCalls, 1) == 1 {
				_, _ = w.Write([]byte(`{"code":0,"success":true,"result":{"todaySignIn":false,"total":100,"toReceive":10,"receiveList":[{"recordId":111,"cloudNum":10,"cloudType":0}]}}`))
				return
			}
			_, _ = w.Write([]byte(`{"code":0,"success":true,"result":{"todaySignIn":true,"signInPoints":10,"total":110,"toReceive":10,"receiveList":[{"recordId":111,"cloudNum":10,"cloudType":0}]}}`))
		case strings.HasSuffix(r.URL.Path, "/signin/page/startSignIn"):
			_, _ = w.Write([]byte(`{"code":0,"success":true,"result":{"todaySignIn":true,"signInPoints":10,"total":110,"toReceive":10}}`))
		case strings.HasSuffix(r.URL.Path, "/signin/page/receiveV3"):
			atomic.AddInt32(&claims, 1)
			_, _ = w.Write([]byte(`{"code":0,"success":true,"result":{"receive":10,"total":120}}`))
		default:
			t.Errorf("未预期请求: %s", r.URL.Path)
		}
	}))

	creds := caiyunCreds(t, nil)
	delete(creds, "device_id")
	result, err := plugin.Execute(context.Background(), &sign.Context{
		Action:      "daily_sign",
		Credentials: creds,
		Settings:    map[string]any{"caiyun_delay_ms": 0, "caiyun_tasks": false, "caiyun_warmup": false},
	})
	if err != nil {
		t.Fatalf("执行失败: %v", err)
	}
	if result.Status != "succeeded" {
		t.Fatalf("签到成功不应被领取跳过改写: %+v", result)
	}
	if got := atomic.LoadInt32(&claims); got != 0 {
		t.Fatalf("设备注册失败时不能发 receiveV3，实际 %d 次", got)
	}
	record := result.Records[0]
	if !strings.Contains(record.Message, "设备指纹未注册，跳过云朵领取") {
		t.Fatalf("应提示跳过领取: %s", record.Message)
	}
	if record.Metrics["claim_skipped"] != "device_unregistered" {
		t.Fatalf("指标应记录跳过原因: %v", record.Metrics)
	}
}

func TestCaiyunClaimFailureKeepsSignInResult(t *testing.T) {
	flow := &caiyunFullFlow{
		total:     100,
		claimFail: `{"code":615,"msg":"请使用App领取"}`,
		pending:   []map[string]any{{"recordId": int64(111), "cloudNum": 15, "cloudType": 0}},
	}
	plugin := caiyunFlowPlugin(t, flow)

	result, err := plugin.Execute(context.Background(), &sign.Context{
		Action:      "daily_sign",
		Credentials: caiyunCreds(t, nil),
		Settings:    map[string]any{"caiyun_delay_ms": 0, "caiyun_tasks": false},
	})
	if err != nil {
		t.Fatalf("执行失败: %v", err)
	}
	// 领云朵失败不能把已经成功的签到翻成失败。
	if result.Status != "succeeded" || result.Records[0].Status != "succeeded" {
		t.Fatalf("签到结论不应被入账环节改写: %+v", result)
	}
	record := result.Records[0]
	if !strings.Contains(record.Message, "App") {
		t.Fatalf("应提示改为 App 内领取: %s", record.Message)
	}
	if record.Metrics["claim_app_required"] != true {
		t.Fatalf("指标应记录需 App 领取: %v", record.Metrics)
	}
	if record.Metrics["claim_issues"] == nil {
		t.Fatalf("未领取的原因应留在指标里: %v", record.Metrics)
	}
}

func TestCaiyunTaskTableAfterSignIn(t *testing.T) {
	flow := &caiyunFullFlow{
		total:      100,
		taskMarket: "sign_in_3",
		tasks:      []string{`{"id":409,"name":"从固定入口访问云朵中心","currstep":0,"process":0,"stepTypeSet":["click","finish"]}`},
	}
	plugin := caiyunFlowPlugin(t, flow)

	result, err := plugin.Execute(context.Background(), &sign.Context{
		Action:      "daily_sign",
		Credentials: caiyunCreds(t, nil),
		Settings:    map[string]any{"caiyun_delay_ms": 0, "caiyun_claim": false},
	})
	if err != nil {
		t.Fatalf("执行失败: %v", err)
	}
	if flow.clicks == 0 {
		t.Fatalf("任务表里的纯协议任务应被点击推进")
	}
	record := result.Records[0]
	if record.Metrics["tasks_done"] == nil && record.Metrics["tasks_pending"] == nil {
		t.Fatalf("任务结果应写进指标: %v", record.Metrics)
	}
}

func TestCaiyunPostStepsRespectSettings(t *testing.T) {
	flow := &caiyunFullFlow{
		total:      100,
		pending:    []map[string]any{{"recordId": int64(111), "cloudNum": 15, "cloudType": 0}},
		taskMarket: "sign_in_3",
		tasks:      []string{`{"id":409,"name":"入口","stepTypeSet":["click","finish"]}`},
	}
	plugin := caiyunFlowPlugin(t, flow)

	if _, err := plugin.Execute(context.Background(), &sign.Context{
		Action:      "daily_sign",
		Credentials: caiyunCreds(t, nil),
		Settings:    caiyunSignOnly(),
	}); err != nil {
		t.Fatalf("执行失败: %v", err)
	}
	if flow.claims != 0 || flow.clicks != 0 {
		t.Fatalf("关掉入账环节后不应发起领云朵/任务请求: claims=%d clicks=%d", flow.claims, flow.clicks)
	}
}

func TestCaiyunReclaimsTaskCloudAfterTasks(t *testing.T) {
	flow := &caiyunFullFlow{
		total:      100,
		taskMarket: "sign_in_3",
		taskReward: 8,
		tasks:      []string{`{"id":409,"name":"从固定入口访问云朵中心","currstep":0,"process":0,"stepTypeSet":["click","finish"]}`},
	}
	plugin := caiyunFlowPlugin(t, flow)

	result, err := plugin.Execute(context.Background(), &sign.Context{
		Action:      "daily_sign",
		Credentials: caiyunCreds(t, nil),
		Settings:    map[string]any{"caiyun_delay_ms": 0},
	})
	if err != nil {
		t.Fatalf("执行失败: %v", err)
	}
	// 签到后第一次领云朵时列表为空（0 次 receiveV3）；任务完成产生 8 云朵，
	// 任务表之后必须再领一次，当天才入账。
	if flow.claims != 1 {
		t.Fatalf("任务产生的云朵应被回收一次，实际 receiveV3 %d 次", flow.claims)
	}
	record := result.Records[0]
	if got, _ := record.Rewards["cloud_claimed"].(int); got != 8 {
		t.Fatalf("回收数量应写回记录: %v", record.Rewards["cloud_claimed"])
	}
	// 100 + 签到 10 + 任务 8。
	if got, _ := record.Rewards["cloud_total"].(int); got != 118 {
		t.Fatalf("回收后余额应为 118，实际 %v", record.Rewards["cloud_total"])
	}
	if !strings.Contains(record.Message, "领取 8 云朵") {
		t.Fatalf("消息应包含任务云朵回收结果: %s", record.Message)
	}
}
