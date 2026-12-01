package caiyun

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSignInInfoParsesState(t *testing.T) {
	var gotHeaders http.Header
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeaders = r.Header.Clone()
		if !strings.HasSuffix(r.URL.Path, "/signin/page/infoV3") {
			t.Errorf("签到状态接口路径不对: %s", r.URL.Path)
		}
		if r.URL.Query().Get("client") != "app" {
			t.Errorf("缺少 client=app: %s", r.URL.RawQuery)
		}
		_, _ = w.Write([]byte(`{"code":0,"success":true,"result":{"todaySignIn":false,"signInPoints":5,"total":120,"toReceive":3,"nextMonthGet":12,"curMonthBackup":true,"curMonthBackupTaskAccept":true,"curMonthBackupSignAccept":false,"cal":[{"t":true,"s":"1"}]}}`))
	}))
	defer server.Close()

	client := testClient(t, Endpoints{MobileMarket: server.URL + "/ycloud", Portal: "https://m.mcloud.139.com/portal/mobilecloud/index.html"})
	client.SetJWTToken(testJWT(time.Now().Add(time.Hour), "d"))
	state, err := client.SignInInfo(context.Background())
	if err != nil {
		t.Fatalf("读状态失败: %v", err)
	}
	if !state.Success || state.Code != "0" {
		t.Fatalf("状态解析不对: %+v", state)
	}
	if !state.Result.TodaySigned() {
		t.Error("日历标记今天已签，TodaySigned 应为 true")
	}
	if state.Result.Total != 120 || state.Result.ToReceive != 3 || state.Result.NextMonthGet != 12 {
		t.Fatalf("业务字段解析不对: %+v", state.Result)
	}
	// 补签入口的两个开关必须解析出来（当前不做补签，但要能读到可用性）。
	if !state.Result.CurMonthBackup || !state.Result.CurMonthBackupTaskAccept || state.Result.CurMonthBackupSignAccept {
		t.Fatalf("补签字段解析不对: %+v", state.Result)
	}
	if !state.Result.BackupAvailable() {
		t.Error("有补签入口时 BackupAvailable 应为 true")
	}

	for header, want := range map[string]string{
		"Activityid":  "sign_in_3",
		"Appversion":  marketAppVersion,
		"Deviceid":    "BCFF2BBA6881DD8E4971803C63DDB5E4",
		"Origin":      "https://m.mcloud.139.com",
		"Showloading": "true",
	} {
		if got := gotHeaders.Get(header); got != want {
			t.Errorf("请求头 %s = %q，期望 %q", header, got, want)
		}
	}
	if gotHeaders.Get("Jwttoken") == "" {
		t.Error("签到请求必须带 jwtToken")
	}
	if referer := gotHeaders.Get("Referer"); !strings.Contains(referer, "targetSourceId=001005") {
		t.Errorf("Referer 必须是活动入口页: %q", referer)
	}
}

func TestSignInInfoKeepsBusinessError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"code":1001,"msg":"系统繁忙，请稍后再试"}`))
	}))
	defer server.Close()
	client := testClient(t, Endpoints{MobileMarket: server.URL + "/ycloud"})
	state, err := client.SignInInfo(context.Background())
	if err != nil {
		t.Fatalf("业务失败不应返回传输错误: %v", err)
	}
	if state.Success {
		t.Fatal("非 0 code 不应判定为成功")
	}
	if state.Code != "1001" || !strings.Contains(state.Message, "系统繁忙") {
		t.Fatalf("业务错误信息丢失: %+v", state)
	}
}

func TestSignInInfoRejectsHTTPError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()
	client := testClient(t, Endpoints{MobileMarket: server.URL + "/ycloud"}, WithRetryPolicy(0, 0))
	if _, err := client.SignInInfo(context.Background()); err == nil {
		t.Fatal("HTTP 403 必须报错")
	}
}

// TestStartSignInIsNotRetried 是这条链路最关键的约束：
// startSignIn 是变更类 GET，超时可能已经签到成功，绝不能重放。
func TestStartSignInIsNotRetried(t *testing.T) {
	var startCalls int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/signin/page/startSignIn") {
			atomic.AddInt32(&startCalls, 1)
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	client := testClient(t, Endpoints{MobileMarket: server.URL + "/ycloud"}, WithRetryPolicy(3, time.Millisecond))
	if _, err := client.StartSignIn(context.Background()); err == nil {
		t.Fatal("5xx 应当报错")
	}
	if got := atomic.LoadInt32(&startCalls); got != 1 {
		t.Fatalf("startSignIn 只应请求一次，实际 %d 次", got)
	}

	// 同一份 5xx 下，读状态接口是可以重试的（幂等）。
	var infoCalls int32
	infoServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&infoCalls, 1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer infoServer.Close()
	client = testClient(t, Endpoints{MobileMarket: infoServer.URL + "/ycloud"}, WithRetryPolicy(2, time.Millisecond))
	if _, err := client.SignInInfo(context.Background()); err == nil {
		t.Fatal("5xx 应当报错")
	}
	if got := atomic.LoadInt32(&infoCalls); got != 3 {
		t.Fatalf("infoV3 应重试到 3 次，实际 %d 次", got)
	}
}

func TestWarmUpJournalsVisitTrailOnce(t *testing.T) {
	var portalCalls, journalCalls int32
	var bodies []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/portal/"):
			atomic.AddInt32(&portalCalls, 1)
			_, _ = w.Write([]byte("<html>sign in</html>"))
		case strings.HasSuffix(r.URL.Path, "/visitlog/journaling"):
			atomic.AddInt32(&journalCalls, 1)
			raw, _ := io.ReadAll(r.Body)
			bodies = append(bodies, string(raw))
			_, _ = w.Write([]byte(`{"code":0}`))
		default:
			t.Errorf("未预期路径: %s", r.URL.Path)
		}
	}))
	defer server.Close()

	client := testClient(t, Endpoints{
		MobileMarket: server.URL + "/ycloud",
		Portal:       server.URL + "/portal/mobilecloud/index.html",
		Journaling:   server.URL + "/ycloud/visitlog/journaling",
	})
	if err := client.WarmUp(context.Background()); err != nil {
		t.Fatalf("预热失败: %v", err)
	}
	if got := atomic.LoadInt32(&portalCalls); got != 1 {
		t.Fatalf("入口页应访问 1 次，实际 %d", got)
	}
	if got := atomic.LoadInt32(&journalCalls); got != int32(len(warmUpKeywords)) {
		t.Fatalf("埋点应为 %d 条，实际 %d", len(warmUpKeywords), got)
	}
	for _, body := range bodies {
		if !strings.Contains(body, "module=uservisit") || !strings.Contains(body, "marketName=sign_in_3") {
			t.Errorf("埋点请求体不对: %s", body)
		}
	}
	// 已预热过的实例不应重复埋点。
	if err := client.WarmUp(context.Background()); err != nil {
		t.Fatalf("重复预热应直接返回: %v", err)
	}
	if got := atomic.LoadInt32(&journalCalls); got != int32(len(warmUpKeywords)) {
		t.Fatalf("重复预热不应再发埋点，实际 %d 条", got)
	}
}

func TestWarmUpFailsOnBrokenPortal(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer server.Close()
	client := testClient(t, Endpoints{
		Portal:     server.URL + "/portal/mobilecloud/index.html",
		Journaling: server.URL + "/journaling",
	}, WithRetryPolicy(0, 0))
	err := client.WarmUp(context.Background())
	if err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("入口页异常应报错并带状态码，得到 %v", err)
	}
}

func TestPortalURLContainsSessionFields(t *testing.T) {
	client := testClient(t, Endpoints{Portal: "https://m.mcloud.139.com/portal/mobilecloud/index.html"}, WithSourceID("1097"))
	client.SetSSOToken("sso+token/1")
	got := client.PortalURL()
	for _, want := range []string{"path=newsignin", "sourceid=1097", "targetSourceId=001005", "token=sso%2Btoken%2F1"} {
		if !strings.Contains(got, want) {
			t.Errorf("PortalURL 缺少 %q: %s", want, got)
		}
	}
	withQuery := portalURL("https://example.com/portal?x=1", "t", "2")
	if !strings.Contains(withQuery, "?x=1&path=newsignin") {
		t.Errorf("已有查询串时应使用 &，得到 %s", withQuery)
	}
}

func TestSuccessIntCodeAndCodeText(t *testing.T) {
	zero, other := 0, 1001
	if !successIntCode(&zero) || successIntCode(&other) || successIntCode(nil) {
		t.Fatal("successIntCode 判定错误")
	}
	if codeText(&other) != "1001" || codeText(nil) != "missing" {
		t.Fatalf("codeText 输出不对: %s / %s", codeText(&other), codeText(nil))
	}
	if firstNonEmpty("", "  ", "x") != "x" {
		t.Fatal("firstNonEmpty 应跳过空白")
	}
	if !boolValue("1") || boolValue("0") || boolValue(nil) {
		t.Fatalf("boolValue 判定错误")
	}
}

// TestCircuitBreakerOpensAfterRepeatedFailures 保证上游整体不可用时不再继续打。
func TestCircuitBreakerOpensAfterRepeatedFailures(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	client := testClient(t, Endpoints{MobileMarket: server.URL + "/ycloud"}, WithRetryPolicy(0, 0))

	for i := 0; i < circuitFailureThreshold; i++ {
		if _, err := client.SignInInfo(context.Background()); err == nil {
			t.Fatalf("第 %d 次 5xx 应当报错", i+1)
		}
	}
	_, err := client.SignInInfo(context.Background())
	if !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("连续失败后应熔断，得到 %v", err)
	}
}
