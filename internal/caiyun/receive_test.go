package caiyun

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// cloudClaimServer 是一个可编排的「云朵中心」：按顺序返回 infoV3 快照，
// 并把 receiveV3 的请求体与请求头记录下来。
type cloudClaimServer struct {
	infos      []string
	infoCalls  int32
	claims     int32
	claimBody  []map[string]any
	claimHdr   []http.Header
	claimResp  string         // 覆盖全部 receiveV3 的回包
	claimReply map[int]string // 按 cloudId 给定回包；都没配时用 default
}

const defaultClaimReply = `{"code":0,"success":true,"result":{"receive":10,"total":110}}`

func (s *cloudClaimServer) start(t *testing.T) (*Client, *cloudClaimServer) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/portal/"):
			_, _ = w.Write([]byte("<html></html>"))
		case strings.HasSuffix(r.URL.Path, "/visitlog/journaling"):
			_, _ = w.Write([]byte(`{"code":0}`))
		case strings.HasSuffix(r.URL.Path, "/signin/page/infoV3"):
			index := int(atomic.AddInt32(&s.infoCalls, 1)) - 1
			if index >= len(s.infos) {
				index = len(s.infos) - 1
			}
			_, _ = w.Write([]byte(s.infos[index]))
		case strings.HasSuffix(r.URL.Path, "/signin/page/receiveV3"):
			atomic.AddInt32(&s.claims, 1)
			raw, _ := io.ReadAll(r.Body)
			var body map[string]any
			_ = json.Unmarshal(raw, &body)
			s.claimBody = append(s.claimBody, body)
			s.claimHdr = append(s.claimHdr, r.Header.Clone())
			if s.claimResp != "" {
				_, _ = w.Write([]byte(s.claimResp))
				return
			}
			id, _ := body["cloudId"].(float64)
			if reply, ok := s.claimReply[int(id)]; ok {
				_, _ = w.Write([]byte(reply))
				return
			}
			_, _ = w.Write([]byte(defaultClaimReply))
		default:
			t.Errorf("未预期请求: %s", r.URL.Path)
		}
	}))
	t.Cleanup(server.Close)
	client := testClient(t, Endpoints{
		MobileMarket: server.URL + "/ycloud",
		Portal:       server.URL + "/portal/mobilecloud/index.html",
		Journaling:   server.URL + "/ycloud/visitlog/journaling",
	})
	client.SetJWTToken(testJWT(time.Now().Add(time.Hour), "d"))
	return client, s
}

func TestClaimCloudClaimsEachPendingReward(t *testing.T) {
	srv := &cloudClaimServer{
		claimReply: map[int]string{
			111: `{"code":0,"success":true,"result":{"receive":10,"total":110}}`,
			222: `{"code":0,"success":true,"result":{"receive":5,"total":115}}`,
		},
		infos: []string{
			// 领取前：两条可领记录
			`{"code":0,"success":true,"result":{"total":100,"toReceive":15,"receiveList":[{"recordId":111,"cloudNum":10,"cloudType":0},{"recordId":222,"cloudNum":5,"cloudType":0}]}}`,
			// 领完 111
			`{"code":0,"success":true,"result":{"total":110,"toReceive":5,"receiveList":[{"recordId":222,"cloudNum":5,"cloudType":0}]}}`,
			// 领完 222
			`{"code":0,"success":true,"result":{"total":115,"toReceive":0,"receiveList":[]}}`,
		},
	}
	client, _ := srv.start(t)

	claim, err := client.ClaimCloud(context.Background())
	if err != nil {
		t.Fatalf("领取云朵失败: %v", err)
	}
	if claim.Claimed != 2 || claim.Received != 15 {
		t.Fatalf("领取统计不对: %+v", claim)
	}
	if claim.Total != 115 || claim.ToReceive != 0 {
		t.Fatalf("领取后余额/待领不对: %+v", claim)
	}
	if len(claim.Issues) != 0 {
		t.Fatalf("顺利领取不应有遗留问题: %v", claim.Issues)
	}
	if got := srv.claims; got != 2 {
		t.Fatalf("应逐条领取两次，实际 %d 次", got)
	}
	if len(srv.claimBody) != 2 {
		t.Fatalf("领取请求体记录数不对: %d", len(srv.claimBody))
	}
	// 第一条与第二条必须各领一次，且字段与上游一致。
	wantIDs := []float64{111, 222}
	for index, body := range srv.claimBody {
		if body["cloudId"] != wantIDs[index] {
			t.Errorf("第 %d 次领取 cloudId = %v，期望 %v", index+1, body["cloudId"], wantIDs[index])
		}
		if body["client"] != "app" || body["cloudType"] != float64(0) {
			t.Errorf("领取请求体字段不对: %v", body)
		}
		if body["deviceId"] != "BCFF2BBA6881DD8E4971803C63DDB5E4" {
			t.Errorf("领取请求必须带 deviceId: %v", body["deviceId"])
		}
	}
	if got := srv.claimHdr[0].Get("Isdeviceid"); got != "true" {
		t.Errorf("领取请求必须带 isDeviceId:true，实际 %q", got)
	}
	if !strings.Contains(claim.Summary(), "领取 15 云朵（2 项）") {
		t.Errorf("结论文案不对: %s", claim.Summary())
	}
}

func TestClaimCloudSkipsAggregateAndDuplicates(t *testing.T) {
	srv := &cloudClaimServer{
		claimReply: map[int]string{
			111: `{"code":0,"success":true,"result":{"receive":10,"total":60}}`,
		},
		infos: []string{
			// 聚合条目（cloudType=4）、重复 ID、零 ID 都要跳过
			`{"code":0,"success":true,"result":{"total":50,"toReceive":10,"receiveList":[{"recordId":111,"cloudNum":10,"cloudType":0},{"recordId":111,"cloudNum":10,"cloudType":0},{"recordId":0,"cloudId":333,"cloudNum":8,"cloudType":4}]}}`,
			`{"code":0,"success":true,"result":{"total":60,"toReceive":0,"receiveList":[]}}`,
		},
	}
	client, _ := srv.start(t)

	claim, err := client.ClaimCloud(context.Background())
	if err != nil {
		t.Fatalf("领取云朵失败: %v", err)
	}
	if srv.claims != 1 {
		t.Fatalf("重复 ID 与聚合条目都应跳过，实际领取 %d 次", srv.claims)
	}
	if claim.Claimed != 1 || claim.Received != 10 {
		t.Fatalf("领取统计不对: %+v", claim)
	}
}

func TestClaimCloudRejectsInconsistentBalance(t *testing.T) {
	srv := &cloudClaimServer{
		infos: []string{
			`{"code":0,"success":true,"result":{"total":100,"toReceive":10,"receiveList":[{"recordId":111,"cloudNum":10,"cloudType":0}]}}`,
			// 回读：记录消失但余额只涨到 105，与回包 receive=10 对不上
			`{"code":0,"success":true,"result":{"total":105,"toReceive":0,"receiveList":[]}}`,
		},
		claimResp: `{"code":0,"success":true,"result":{"receive":10,"total":105}}`,
	}
	client, _ := srv.start(t)

	claim, err := client.ClaimCloud(context.Background())
	if err != nil {
		t.Fatalf("领取云朵失败: %v", err)
	}
	if claim.Claimed != 0 || claim.Received != 0 {
		t.Fatalf("余额对不上时不能记已到账: %+v", claim)
	}
	if len(claim.Issues) == 0 || !strings.Contains(strings.Join(claim.Issues, ";"), "余额变化不一致") {
		t.Fatalf("应记录余额不一致: %v", claim.Issues)
	}
}

func TestClaimCloudMarksAppRequired(t *testing.T) {
	srv := &cloudClaimServer{
		infos: []string{
			`{"code":0,"success":true,"result":{"total":100,"toReceive":10,"receiveList":[{"recordId":111,"cloudNum":10,"cloudType":0}]}}`,
			`{"code":0,"success":true,"result":{"total":100,"toReceive":10,"receiveList":[{"recordId":111,"cloudNum":10,"cloudType":0}]}}`,
		},
		claimResp: `{"code":615,"msg":"请使用App领取"}`,
	}
	client, _ := srv.start(t)

	claim, err := client.ClaimCloud(context.Background())
	if err != nil {
		t.Fatalf("领取云朵失败: %v", err)
	}
	if !claim.AppRequired {
		t.Fatal("615 应标记为需要 App 领取")
	}
	if !strings.Contains(claim.Summary(), "App") {
		t.Errorf("结论文案应提示 App 领取: %s", claim.Summary())
	}
	if len(claim.Issues) == 0 || !strings.Contains(strings.Join(claim.Issues, ";"), "仍有 10 云朵待领取") {
		t.Errorf("未领取的云朵应留在待领提示里: %v", claim.Issues)
	}
}

func TestClaimCloudFailsBeforeStateRead(t *testing.T) {
	srv := &cloudClaimServer{infos: []string{`{"code":1001,"msg":"系统繁忙"}`}}
	client, _ := srv.start(t)

	if _, err := client.ClaimCloud(context.Background()); err == nil {
		t.Fatal("读不到待领状态时必须返回错误")
	}
	if srv.claims != 0 {
		t.Fatalf("状态未确认时不应发出领取请求，实际 %d 次", srv.claims)
	}
}

func TestClaimCloudProceedsWhenWarmUpFails(t *testing.T) {
	var infoCalls, claims int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/portal/"):
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("portal unavailable"))
		case strings.HasSuffix(r.URL.Path, "/signin/page/infoV3"):
			if atomic.AddInt32(&infoCalls, 1) == 1 {
				_, _ = w.Write([]byte(`{"code":0,"success":true,"result":{"total":100,"toReceive":10,"receiveList":[{"recordId":111,"cloudNum":10,"cloudType":0}]}}`))
				return
			}
			_, _ = w.Write([]byte(`{"code":0,"success":true,"result":{"total":110,"toReceive":0,"receiveList":[]}}`))
		case strings.HasSuffix(r.URL.Path, "/signin/page/receiveV3"):
			atomic.AddInt32(&claims, 1)
			_, _ = w.Write([]byte(`{"code":0,"success":true,"result":{"receive":10,"total":110}}`))
		default:
			t.Errorf("未预期请求: %s", r.URL.Path)
		}
	}))
	defer server.Close()
	client := testClient(t, Endpoints{
		MobileMarket: server.URL + "/ycloud",
		Portal:       server.URL + "/portal/mobilecloud/index.html",
		Journaling:   server.URL + "/ycloud/visitlog/journaling",
	})
	client.SetJWTToken(testJWT(time.Now().Add(time.Hour), "d"))

	claim, err := client.ClaimCloud(context.Background())
	if err != nil {
		t.Fatalf("预热失败不应阻断领取: %v", err)
	}
	if got := atomic.LoadInt32(&claims); got != 1 {
		t.Fatalf("应继续领取一次，实际 %d 次", got)
	}
	if claim.Claimed != 1 || claim.Received != 10 || claim.Total != 110 {
		t.Fatalf("领取结果不对: %+v", claim)
	}
}

func TestPrepareReceiveJournalsOnce(t *testing.T) {
	var keywords []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/portal/"):
			_, _ = w.Write([]byte("<html></html>"))
		case strings.HasSuffix(r.URL.Path, "/visitlog/journaling"):
			raw, _ := io.ReadAll(r.Body)
			keywords = append(keywords, string(raw))
			_, _ = w.Write([]byte(`{"code":0}`))
		default:
			t.Errorf("未预期请求: %s", r.URL.Path)
		}
	}))
	defer server.Close()
	client := testClient(t, Endpoints{
		MobileMarket: server.URL + "/ycloud",
		Portal:       server.URL + "/portal/mobilecloud/index.html",
		Journaling:   server.URL + "/ycloud/visitlog/journaling",
	})

	for i := 0; i < 2; i++ {
		if err := client.PrepareReceive(context.Background()); err != nil {
			t.Fatalf("准备领取会话失败: %v", err)
		}
	}
	if got := len(keywords); got != len(warmUpKeywords)+1 {
		t.Fatalf("埋点应只打一轮（%d 条 + 1 条领取入口），实际 %d 条", len(warmUpKeywords), got)
	}
	if !strings.Contains(keywords[len(keywords)-1], receiveWarmUpKeyword) {
		t.Fatalf("最后一条埋点必须是 %s: %s", receiveWarmUpKeyword, keywords[len(keywords)-1])
	}
}

func TestPrepareReceiveHonoursWarmUpSetting(t *testing.T) {
	var requests int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&requests, 1)
		_, _ = w.Write([]byte(`{"code":0}`))
	}))
	defer server.Close()
	client := testClient(t, Endpoints{
		MobileMarket: server.URL + "/ycloud",
		Portal:       server.URL + "/portal/mobilecloud/index.html",
		Journaling:   server.URL + "/ycloud/visitlog/journaling",
	})
	client.SetWarmUpEnabled(false)
	if err := client.PrepareReceive(context.Background()); err != nil {
		t.Fatalf("准备领取会话失败: %v", err)
	}
	if got := atomic.LoadInt32(&requests); got != 0 {
		t.Fatalf("关掉预热后不应再发入口页/埋点请求，实际 %d 次", got)
	}
}
