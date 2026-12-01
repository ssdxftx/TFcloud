package caiyun

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// taskServer 是一个可编程的「任务表」上游：任务表内容按渠道可改，
// 点击与领奖请求都会被记录下来。
type taskServer struct {
	mu      sync.Mutex
	tables  map[string]string
	clicks  []string
	rewards []string
	// onClick 在登记一步之后调用，用来模拟服务端推进一步。
	onClick func(server *taskServer, market string, id int)
	t       *testing.T
}

func (s *taskServer) setTable(market, body string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tables == nil {
		s.tables = map[string]string{}
	}
	s.tables[market] = body
}

func (s *taskServer) start(t *testing.T) *Client {
	t.Helper()
	s.t = t
	if s.tables == nil {
		s.tables = map[string]string{}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/portal/"):
			_, _ = w.Write([]byte("<html></html>"))
		case strings.HasSuffix(r.URL.Path, "/visitlog/journaling"):
			_, _ = w.Write([]byte(`{"code":0}`))
		case strings.HasSuffix(r.URL.Path, "/signin/task/taskListV3"):
			raw, _ := io.ReadAll(r.Body)
			var body map[string]any
			_ = json.Unmarshal(raw, &body)
			market, _ := body["marketname"].(string)
			if body["clientVersion"] != "13.2.5" {
				t.Errorf("任务表 clientVersion 不对: %v", body["clientVersion"])
			}
			if got := r.Header.Get("Activityid"); got != market {
				t.Errorf("任务表 activityId = %q，期望 %q", got, market)
			}
			if got := r.Header.Get("Appversion"); got != marketAppVersion {
				t.Errorf("任务表 appVersion = %q，期望 %q", got, marketAppVersion)
			}
			s.mu.Lock()
			reply, ok := s.tables[market]
			s.mu.Unlock()
			if !ok {
				reply = `{"code":0,"success":true,"result":[]}`
			}
			_, _ = w.Write([]byte(reply))
		case strings.HasSuffix(r.URL.Path, "/signin/task/click"):
			id := r.URL.Query().Get("id")
			key := r.URL.Query().Get("key")
			market := r.Header.Get("Activityid")
			s.mu.Lock()
			s.clicks = append(s.clicks, fmt.Sprintf("%s/%s/%s", market, key, id))
			hook := s.onClick
			s.mu.Unlock()
			var number int
			_, _ = fmt.Sscan(id, &number)
			if hook != nil {
				hook(s, market, number)
			}
			_, _ = w.Write([]byte(`{"code":0,"success":true}`))
		case strings.HasSuffix(r.URL.Path, "/signin/page/receiveTask"):
			s.mu.Lock()
			s.rewards = append(s.rewards, r.Header.Get("Activityid")+"/"+r.URL.Query().Get("taskId"))
			s.mu.Unlock()
			_, _ = w.Write([]byte(`{"code":0,"success":true}`))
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
	return client
}

// 一条只有点击类步骤的任务表。
func taskTable(tasks ...string) string {
	return `{"code":0,"success":true,"result":[` + strings.Join(tasks, ",") + `]}`
}

func TestTaskListParsesV3Array(t *testing.T) {
	srv := &taskServer{}
	srv.setTable(signInMarketMain, taskTable(
		`{"id":409,"name":"从固定入口访问云朵中心","status":0,"currstep":0,"stepTypeSet":["click","finish"]}`,
	))
	client := srv.start(t)

	tasks, err := client.TaskList(context.Background(), signInMarketMain)
	if err != nil {
		t.Fatalf("读取任务表失败: %v", err)
	}
	if len(tasks) != 1 || tasks[0].ID != 409 || tasks[0].MarketName != signInMarketMain {
		t.Fatalf("任务解析不对: %+v", tasks)
	}
	if _, err := client.TaskList(context.Background(), "sign_in_999"); err == nil {
		t.Fatal("未知渠道必须报错")
	}
}

func TestTaskListRejectsBusinessFailure(t *testing.T) {
	srv := &taskServer{}
	srv.setTable(signInMarketMain, `{"code":1001,"msg":"系统繁忙"}`)
	client := srv.start(t)
	if _, err := client.TaskList(context.Background(), signInMarketMain); err == nil {
		t.Fatal("非 0 code 必须报错")
	}
}

func TestTaskClickKeysWhitelist(t *testing.T) {
	cases := []struct {
		name string
		task SignInTask
		want []string
	}{
		{
			name: "只有 click 步骤",
			task: SignInTask{ID: 1, StepTypeSet: []string{"click"}},
			want: []string{"task"},
		},
		{
			name: "click + sendcloud",
			task: SignInTask{ID: 2, StepTypeSet: []string{"click", "sendcloud"}},
			want: []string{"task"},
		},
		{
			name: "click + finish",
			task: SignInTask{ID: 3, StepTypeSet: []string{"CLICK", "Finish"}},
			want: []string{"task"},
		},
		{
			name: "需要上传：纯协议做不到",
			task: SignInTask{ID: 522, StepTypeSet: []string{"click", "upload"}},
			want: nil,
		},
		{
			name: "只有未知步骤",
			task: SignInTask{ID: 4, StepTypeSet: []string{"mailcallback"}},
			want: nil,
		},
		{
			name: "没有步骤",
			task: SignInTask{ID: 5},
			want: nil,
		},
		{
			name: "409 首轮两格",
			task: SignInTask{ID: 409, CurrStep: 0},
			want: []string{"task", "task2"},
		},
		{
			name: "409 第二轮只补 task2",
			task: SignInTask{ID: 409, CurrStep: 1},
			want: []string{"task2"},
		},
		{
			name: "549 不可领取时不点",
			task: SignInTask{ID: 549, Button: map[string]map[string]any{"b": {"canReceive": float64(0)}}},
			want: nil,
		},
		{
			name: "549 可领取时点一次",
			task: SignInTask{ID: 549, StepTypeSet: []string{"click"}, Button: map[string]map[string]any{"b": {"canReceive": float64(1)}}},
			want: []string{"task"},
		},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			got := item.task.ClickKeys()
			if strings.Join(got, ",") != strings.Join(item.want, ",") {
				t.Fatalf("点击键不对: 得到 %v，期望 %v", got, item.want)
			}
		})
	}
}

func TestTaskCompletedPredicates(t *testing.T) {
	if !(SignInTask{State: "finish"}).Completed() {
		t.Error("state=finish 应判定完成")
	}
	if !(SignInTask{Status: 1}).Completed() {
		t.Error("status=1 应判定完成")
	}
	if (SignInTask{ID: 587, Status: 1}).Completed() {
		t.Error("587 的旧 status 不可信，只有 state=FINISH 才算完成")
	}
	disabled := 0
	if !(SignInTask{Enable: &disabled}).Disabled() {
		t.Error("enable=0 应判定下架")
	}
	if (SignInTask{}).Disabled() {
		t.Error("enable 缺省不能按禁用处理")
	}
	if !(SignInTask{State: "FINISH", Button: map[string]map[string]any{"b": {"canReceive": true}}}).Claimable() {
		t.Error("FINISH + canReceive 应可领奖")
	}
}

func TestAdvanceTaskConfirmsByReread(t *testing.T) {
	srv := &taskServer{}
	srv.setTable(signInMarketMain, taskTable(
		`{"id":500,"name":"每日浏览","currstep":0,"process":0,"stepTypeSet":["click","sendcloud"]}`,
	))
	// 第一次点击推进一格，第二次点击置为完成。
	srv.onClick = func(server *taskServer, market string, id int) {
		if market != signInMarketMain || id != 500 {
			return
		}
		server.mu.Lock()
		clicks := len(server.clicks)
		server.mu.Unlock()
		if clicks == 1 {
			server.setTable(signInMarketMain, taskTable(
				`{"id":500,"name":"每日浏览","currstep":1,"process":50,"stepTypeSet":["click","sendcloud"]}`,
			))
			return
		}
		server.setTable(signInMarketMain, taskTable(
			`{"id":500,"name":"每日浏览","currstep":2,"process":100,"state":"FINISH","stepTypeSet":["click","sendcloud"]}`,
		))
	}
	client := srv.start(t)

	run, err := client.RunTaskTable(context.Background(), TaskOptions{Act: true, Delay: time.Millisecond})
	if err != nil {
		t.Fatalf("任务表执行失败: %v", err)
	}
	if len(run.Done) != 1 || !strings.Contains(run.Done[0], "500") {
		t.Fatalf("应确认任务 500 完成: %+v", run)
	}
	if len(run.Pending) != 0 {
		t.Fatalf("不应有未确认任务: %v", run.Pending)
	}
	if len(srv.clicks) != 2 {
		t.Fatalf("应点击两轮（每轮推进一格），实际 %v", srv.clicks)
	}
	if srv.clicks[0] != "sign_in_3/task/500" {
		t.Fatalf("点击键与任务 ID 不对: %v", srv.clicks)
	}
}

func TestAdvanceTaskSkipsRealBehaviour(t *testing.T) {
	srv := &taskServer{}
	srv.setTable(signInMarketMain, taskTable(
		`{"id":522,"name":"当月上传文件满100个","currstep":0,"stepTypeSet":["click","upload"]}`,
	))
	client := srv.start(t)

	run, err := client.RunTaskTable(context.Background(), TaskOptions{Act: true, Delay: time.Millisecond})
	if err != nil {
		t.Fatalf("任务表执行失败: %v", err)
	}
	if run.Skipped != 1 {
		t.Fatalf("需要真实行为的任务应计入跳过: %+v", run)
	}
	if len(srv.clicks) != 0 {
		t.Fatalf("不能对需要上传的任务发通用点击: %v", srv.clicks)
	}
}

func TestAdvanceTaskPendingWhenStalled(t *testing.T) {
	srv := &taskServer{}
	srv.setTable(signInMarketMain, taskTable(
		`{"id":600,"name":"始终不动的任务","currstep":0,"process":0,"stepTypeSet":["click"]}`,
	))
	client := srv.start(t)

	run, err := client.RunTaskTable(context.Background(), TaskOptions{Act: true, Delay: time.Millisecond})
	if err != nil {
		t.Fatalf("任务表执行失败: %v", err)
	}
	if len(run.Pending) != 1 || !strings.Contains(run.Pending[0], "600") {
		t.Fatalf("连续无进展应记为未确认: %+v", run)
	}
	if len(run.Done) != 0 {
		t.Fatalf("未推进的任务不能记完成: %v", run.Done)
	}
	if len(srv.clicks) != taskStallLimit {
		t.Fatalf("应在 %d 轮无进展后停止，实际点击 %d 次", taskStallLimit, len(srv.clicks))
	}
}

func TestClaimTaskRewardsUsesReceiveTask(t *testing.T) {
	srv := &taskServer{}
	srv.setTable(signInMarketMain, taskTable(
		// 已完成且有领奖位：走 receiveTask
		`{"id":1003,"name":"领奖位","state":"FINISH","button":{"b":{"canReceive":true}},"stepTypeSet":["click"]}`,
		// 旧版 status=1 未领取
		`{"id":700,"name":"旧版任务","status":1,"currstep":1,"stepTypeSet":["click"]}`,
		// 587 的 status 不可信，不能领
		`{"id":587,"name":"多步活动","status":1,"stepTypeSet":["click"]}`,
		// enable=0 只影响是否推进，不影响已完成的奖励领取（与上游一致）
		`{"id":800,"name":"下架任务","status":1,"enable":0,"stepTypeSet":["click"]}`,
	))
	client := srv.start(t)

	run, err := client.RunTaskTable(context.Background(), TaskOptions{Claim: true})
	if err != nil {
		t.Fatalf("任务奖励领取失败: %v", err)
	}
	want := map[string]bool{"sign_in_3/1003": true, "sign_in_3/700": true, "sign_in_3/800": true}
	if len(srv.rewards) != len(want) {
		t.Fatalf("领奖请求不对: %v", srv.rewards)
	}
	for _, item := range srv.rewards {
		if !want[item] {
			t.Fatalf("不该领的任务也被领取了: %v", item)
		}
	}
	if run.Claimed != len(want) {
		t.Fatalf("领取计数不对: %+v", run)
	}
}
