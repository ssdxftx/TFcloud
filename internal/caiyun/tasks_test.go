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
	groups  map[string]string
	clicks  []string
	rewards []string
	// devicePosts 记录 doTaskPost 的调用次数（上游每轮一次）。
	devicePosts int
	// onClick 在登记一步之后调用，用来模拟服务端推进一步。
	onClick func(server *taskServer, market string, id int)
	// onReward 在领取任务奖励之后调用，用来模拟服务端清掉领奖位。
	onReward func(server *taskServer, market string, id int)
	// portalStatus 非 0 时让入口页返回该状态码，用于验证预热失败降级。
	portalStatus int
	t            *testing.T
}

func (s *taskServer) setTable(market, body string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tables == nil {
		s.tables = map[string]string{}
	}
	s.tables[market] = body
}

// setGroup 设置旧版分组表的返回（beiyong1/cloudEmail/…）。
func (s *taskServer) setGroup(group, body string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.groups == nil {
		s.groups = map[string]string{}
	}
	s.groups[group] = body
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
			if s.portalStatus != 0 {
				w.WriteHeader(s.portalStatus)
				_, _ = w.Write([]byte("portal unavailable"))
				return
			}
			_, _ = w.Write([]byte("<html></html>"))
		case strings.HasSuffix(r.URL.Path, "/visitlog/journaling"):
			_, _ = w.Write([]byte(`{"code":0}`))
		case strings.HasSuffix(r.URL.Path, "/signin/page/doTaskPost"):
			s.mu.Lock()
			s.devicePosts++
			s.mu.Unlock()
			_, _ = w.Write([]byte(`{"code":0,"success":true}`))
		case strings.HasSuffix(r.URL.Path, "/signin/task/taskListV2"):
			raw, _ := io.ReadAll(r.Body)
			var body map[string]any
			_ = json.Unmarshal(raw, &body)
			group, _ := body["group"].(string)
			if body["marketname"] != signInMarketMain {
				t.Errorf("V2 任务表 marketname 不对: %v", body["marketname"])
			}
			if body["clientVersion"] != marketClientVer {
				t.Errorf("V2 任务表 clientVersion 不对: %v", body["clientVersion"])
			}
			s.mu.Lock()
			reply, ok := s.groups[group]
			s.mu.Unlock()
			if !ok {
				reply = `{"code":0,"success":true,"result":{"` + group + `":[]}}`
			}
			_, _ = w.Write([]byte(reply))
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
			market := r.Header.Get("Activityid")
			raw := r.URL.Query().Get("taskId")
			var number int
			_, _ = fmt.Sscan(raw, &number)
			s.mu.Lock()
			s.rewards = append(s.rewards, market+"/"+raw)
			hook := s.onReward
			s.mu.Unlock()
			if hook != nil {
				hook(s, market, number)
			}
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

func TestTaskListV2RejectsMissingResult(t *testing.T) {
	srv := &taskServer{}
	srv.setGroup(taskTemporaryGroup, `{"code":0,"success":true}`)
	client := srv.start(t)
	if _, err := client.TaskListV2(context.Background(), taskTemporaryGroup); err == nil {
		t.Fatal("成功响应缺少 result 对象时必须报错")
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

func TestAdvanceTaskSkipsUpstreamSpecialTasks(t *testing.T) {
	srv := &taskServer{}
	srv.setTable(signInMarketMain, taskTable(
		`{"id":106,"name":"手动上传一个文件","currstep":0,"stepTypeSet":["sendcloud","click"]}`,
		`{"id":113,"name":"使用PC客户端","currstep":0,"stepTypeSet":["sendcloud","click"]}`,
		`{"id":431,"name":"去使用移动云手机","currstep":0,"stepTypeSet":["sendcloud","click"]}`,
		`{"id":434,"name":"分享文件领好礼","currstep":0,"stepTypeSet":["sendcloud","click"]}`,
		`{"id":547,"name":"加入一个知识库","currstep":0,"stepTypeSet":["sendcloud","click"]}`,
		`{"id":585,"name":"去体验AI相机","currstep":0,"stepTypeSet":["sendcloud","click"]}`,
		`{"id":604,"name":"去云盘图书馆阅读书籍","currstep":0,"stepTypeSet":["sendcloud","click"]}`,
		`{"id":609,"name":"和AI助手对话","currstep":0,"stepTypeSet":["sendcloud","click"]}`,
		`{"id":1075,"name":"和AI助手对话","currstep":0,"stepTypeSet":["sendcloud","click"]}`,
		`{"id":9999,"name":"体验AI相机","currstep":0,"stepTypeSet":["sendcloud","click"]}`,
	))
	client := srv.start(t)

	run, err := client.RunTaskTable(context.Background(), TaskOptions{
		Act: true, Delay: time.Millisecond, StallStep: time.Millisecond,
	})
	if err != nil {
		t.Fatalf("任务表执行失败: %v", err)
	}
	if len(srv.clicks) != 0 {
		t.Fatalf("真实行为任务不能发通用点击: %v", srv.clicks)
	}
	if run.Skipped != 10 {
		t.Fatalf("真实行为任务应全部计入跳过，实际 %+v", run)
	}
	if len(run.Pending) != 0 {
		t.Fatalf("跳过项不应记为未确认: %v", run.Pending)
	}
}

func TestRunTaskTableProceedsWhenWarmUpFails(t *testing.T) {
	srv := &taskServer{portalStatus: http.StatusInternalServerError}
	srv.setTable(signInMarketMain, taskTable(
		`{"id":500,"name":"纯点击任务","currstep":0,"process":0,"stepTypeSet":["click"]}`,
	))
	srv.onClick = func(server *taskServer, _ string, _ int) {
		server.setTable(signInMarketMain, taskTable(
			`{"id":500,"name":"纯点击任务","currstep":1,"process":100,"state":"FINISH","stepTypeSet":["click"]}`,
		))
	}
	client := srv.start(t)

	run, err := client.RunTaskTable(context.Background(), TaskOptions{
		Act: true, Delay: time.Millisecond, StallStep: time.Millisecond,
	})
	if err != nil {
		t.Fatalf("预热失败不应阻断任务表: %v", err)
	}
	if len(srv.clicks) == 0 {
		t.Fatal("预热失败后仍应继续点击纯协议任务")
	}
	if len(run.Done) != 1 || !strings.Contains(run.Done[0], "500") {
		t.Fatalf("任务应被确认完成: %+v", run)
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
	claimed1003 := `{"id":1003,"name":"领奖位","state":"FINISH","button":{"b":{"canReceive":true}},"stepTypeSet":["click"]}`
	legacy700 := `{"id":700,"name":"旧版任务","status":1,"currstep":1,"stepTypeSet":["click"]}`
	disabled800 := `{"id":800,"name":"下架任务","status":1,"enable":0,"stepTypeSet":["click"]}`
	srv.setTable(signInMarketMain, taskTable(
		// 已完成且有领奖位：走 receiveTask
		claimed1003,
		// 旧版 status=1 未领取
		legacy700,
		// 587 的 status 不可信，不能领
		`{"id":587,"name":"多步活动","status":1,"stepTypeSet":["click"]}`,
		// enable=0 只影响是否推进，不影响已完成的奖励领取（与上游一致）
		disabled800,
	))
	srv.onReward = func(server *taskServer, market string, id int) {
		server.mu.Lock()
		defer server.mu.Unlock()
		body := server.tables[market]
		switch id {
		case 1003:
			body = strings.Replace(body, claimed1003, strings.Replace(claimed1003, "true", "false", 1), 1)
		case 700:
			body = strings.Replace(body, legacy700, strings.Replace(legacy700, `"status":1`, `"status":0`, 1), 1)
		case 800:
			body = strings.Replace(body, disabled800, strings.Replace(disabled800, `"status":1`, `"status":0`, 1), 1)
		}
		server.tables[market] = body
	}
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

// groupTable 构造旧版分组表的响应体。
func groupTable(group string, tasks ...string) string {
	return `{"code":0,"success":true,"result":{"` + group + `":[` + strings.Join(tasks, ",") + `]}}`
}

func TestTaskClickKeysDedicated(t *testing.T) {
	cases := []struct {
		name string
		task SignInTask
		want []string
	}{
		{
			name: "105 绑定公众号只发 wechatbinding",
			task: SignInTask{ID: 105, StepTypeSet: []string{"wechatbinding"}},
			want: []string{"wechatbinding"},
		},
		{
			name: "含 wechatbinding 步骤的任务先点 task 再发专用键",
			task: SignInTask{ID: 106, StepTypeSet: []string{"click", "wechatbinding"}},
			want: []string{"task", "wechatbinding"},
		},
		{
			name: "478 首格发 randomCloudTask",
			task: SignInTask{ID: 478, CurrStep: 0, StepTypeSet: []string{"click"}},
			want: []string{"randomCloudTask"},
		},
		{
			name: "478 后续回到通用 task",
			task: SignInTask{ID: 478, CurrStep: 1, StepTypeSet: []string{"click"}},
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

func TestTaskTableSkipsBuiltinTask(t *testing.T) {
	srv := &taskServer{}
	srv.setTable(signInMarketMain, taskTable(
		`{"id":1021,"name":"邮件通知奖励","currstep":0,"stepTypeSet":["click"]}`,
	))
	client := srv.start(t)

	run, err := client.RunTaskTable(context.Background(), TaskOptions{
		Act: true, Delay: time.Millisecond, StallStep: time.Millisecond,
	})
	if err != nil {
		t.Fatalf("任务表执行失败: %v", err)
	}
	if len(srv.clicks) != 0 {
		t.Fatalf("1021 由独立模块推进，不能发通用点击: %v", srv.clicks)
	}
	if run.Skipped != 1 {
		t.Fatalf("内置跳过应计入跳过数: %+v", run)
	}
}

func TestBuiltinSkipStillClaimsReward(t *testing.T) {
	srv := &taskServer{}
	srv.setTable(signInMarketMain, taskTable(
		`{"id":1021,"name":"邮件通知奖励","state":"FINISH","button":{"b":{"canReceive":true}},"stepTypeSet":["click"]}`,
	))
	// 领取后服务端会把领奖位清掉，第二轮领奖就不会重复领。
	srv.onReward = func(server *taskServer, market string, id int) {
		if id != 1021 {
			return
		}
		server.setTable(signInMarketMain, taskTable(
			`{"id":1021,"name":"邮件通知奖励","state":"FINISH","button":{"b":{"canReceive":false}},"stepTypeSet":["click"]}`,
		))
	}
	client := srv.start(t)

	run, err := client.RunTaskTable(context.Background(), TaskOptions{
		Claim: true, Act: true, Delay: time.Millisecond, StallStep: time.Millisecond,
	})
	if err != nil {
		t.Fatalf("任务表执行失败: %v", err)
	}
	if len(srv.rewards) != 1 || srv.rewards[0] != signInMarketMain+"/1021" {
		t.Fatalf("1021 的领奖位仍应领取: %v", srv.rewards)
	}
	if run.Claimed != 1 || len(srv.clicks) != 0 {
		t.Fatalf("只领不点: claimed=%d clicks=%v", run.Claimed, srv.clicks)
	}
}

func TestTaskTableMergesTemporaryGroup(t *testing.T) {
	srv := &taskServer{}
	srv.setTable(signInMarketMain, taskTable(
		// V3 认为 900 还没做，临时组已经置为完成：以临时组为准。
		`{"id":900,"name":"临时活动","currstep":0,"stepTypeSet":["click"]}`,
	))
	srv.setGroup(taskTemporaryGroup, groupTable(taskTemporaryGroup,
		`{"id":900,"name":"临时活动","currstep":1,"state":"FINISH","stepTypeSet":["click"]}`,
		`{"id":901,"name":"临时组新任务","currstep":0,"stepTypeSet":["click"]}`,
	))
	srv.onClick = func(server *taskServer, market string, id int) {
		if id != 901 {
			return
		}
		server.setGroup(taskTemporaryGroup, groupTable(taskTemporaryGroup,
			`{"id":900,"name":"临时活动","currstep":1,"state":"FINISH","stepTypeSet":["click"]}`,
			`{"id":901,"name":"临时组新任务","currstep":1,"state":"FINISH","stepTypeSet":["click"]}`,
		))
	}
	client := srv.start(t)

	run, err := client.RunTaskTable(context.Background(), TaskOptions{
		Act: true, Delay: time.Millisecond, StallStep: time.Millisecond,
	})
	if err != nil {
		t.Fatalf("任务表执行失败: %v", err)
	}
	if len(srv.clicks) != 1 || srv.clicks[0] != signInMarketMain+"/task/901" {
		t.Fatalf("只应推进临时组里未完成的任务: %v", srv.clicks)
	}
	if len(run.Done) != 1 || !strings.Contains(run.Done[0], "901") {
		t.Fatalf("临时组任务应被确认完成: %+v", run)
	}
}

func TestTaskTableFallsBackToV2Groups(t *testing.T) {
	srv := &taskServer{}
	srv.setTable(signInMarketMain, `{"code":1001,"msg":"系统繁忙"}`)
	srv.setGroup("cloudEmail", groupTable("cloudEmail",
		`{"id":710,"name":"邮箱任务","currstep":0,"stepTypeSet":["click"]}`,
	))
	srv.onClick = func(server *taskServer, market string, id int) {
		if id != 710 {
			return
		}
		server.setGroup("cloudEmail", groupTable("cloudEmail",
			`{"id":710,"name":"邮箱任务","currstep":1,"state":"FINISH","stepTypeSet":["click"]}`,
		))
	}
	client := srv.start(t)

	run, err := client.RunTaskTable(context.Background(), TaskOptions{
		Act: true, Delay: time.Millisecond, StallStep: time.Millisecond,
	})
	if err != nil {
		t.Fatalf("V3 失败应回退 V2 而不是整轮失败: %v", err)
	}
	if len(srv.clicks) != 1 || srv.clicks[0] != signInMarketMain+"/task/710" {
		t.Fatalf("回退后应推进 V2 分组里的任务: %v", srv.clicks)
	}
	if len(run.Done) != 1 || !strings.Contains(run.Done[0], "710") {
		t.Fatalf("V2 任务应被确认完成: %+v", run)
	}
}

func TestTaskTableRegistersDevice(t *testing.T) {
	srv := &taskServer{}
	srv.setTable(signInMarketMain, taskTable(
		`{"id":500,"name":"每日浏览","currstep":2,"process":100,"state":"FINISH","stepTypeSet":["click"]}`,
	))
	client := srv.start(t)

	if _, err := client.RunTaskTable(context.Background(), TaskOptions{Act: true, Delay: time.Millisecond}); err != nil {
		t.Fatalf("任务表执行失败: %v", err)
	}
	if srv.devicePosts != 1 {
		t.Fatalf("每轮应先注册一次任务中心设备，实际 %d 次", srv.devicePosts)
	}
}

func TestTaskTableClaimsAgainAfterAdvancing(t *testing.T) {
	srv := &taskServer{}
	srv.setTable(signInMarketMain, taskTable(
		// 第一轮领奖时 status=0：不可领。
		`{"id":700,"name":"旧版任务","status":0,"currstep":0,"stepTypeSet":["click"]}`,
	))
	srv.onClick = func(server *taskServer, market string, id int) {
		if id != 700 {
			return
		}
		server.setTable(signInMarketMain, taskTable(
			`{"id":700,"name":"旧版任务","status":1,"currstep":1,"stepTypeSet":["click"]}`,
		))
	}
	client := srv.start(t)

	run, err := client.RunTaskTable(context.Background(), TaskOptions{
		Claim: true, Act: true, Delay: time.Millisecond, StallStep: time.Millisecond,
	})
	if err != nil {
		t.Fatalf("任务表执行失败: %v", err)
	}
	if len(srv.rewards) != 1 || srv.rewards[0] != signInMarketMain+"/700" {
		t.Fatalf("本轮刚完成的任务应在第二次领奖时被领取: %v", srv.rewards)
	}
	if run.Claimed != 1 {
		t.Fatalf("领取计数不对: %+v", run)
	}
}

func TestTaskListLegacyFallbackParsesGroups(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/signin/task/taskList") {
			t.Errorf("未预期请求: %s", r.URL.Path)
			return
		}
		if r.URL.Query().Get("marketname") != signInMarketMail {
			t.Errorf("marketname 不对: %s", r.URL.Query().Get("marketname"))
		}
		_, _ = w.Write([]byte(`{"code":0,"success":true,"result":{"email":[{"id":901,"name":"邮箱任务","status":1}]}}`))
	}))
	defer server.Close()

	old := legacyMarketURL
	legacyMarketURL = server.URL
	defer func() { legacyMarketURL = old }()

	client := testClient(t, Endpoints{MobileMarket: server.URL + "/ycloud", Portal: server.URL + "/portal/mobilecloud/index.html"})
	tasks, err := client.taskListLegacy(context.Background(), signInMarketMail)
	if err != nil {
		t.Fatalf("旧版任务表读取失败: %v", err)
	}
	if len(tasks) != 1 || tasks[0].ID != 901 || tasks[0].MarketName != signInMarketMail || tasks[0].Group != "email" {
		t.Fatalf("旧版任务表解析错误: %#v", tasks)
	}
}
