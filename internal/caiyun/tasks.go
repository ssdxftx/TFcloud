package caiyun

// 云朵中心任务表（纯协议子集）。
//
// 上游把签到页当成一个小任务中心：签到本身只是其中一项，另外还有
// 「任务表」——每天点一下就能拿云朵的浏览/入口类任务。这里移植的是
// 其中**只靠协议就能完成**的那一部分：
//
//	POST /ycloud/signin/task/taskListV3          读任务表（m 域，扁平数组）
//	GET  /ycloud/signin/task/click?key=&id=      登记一步
//	GET  /ycloud/signin/page/receiveTask?taskId= 领取任务奖励
//
// 明确不做：上传、AI 相机、分享、邮箱回调、笔记等需要「真实用户行为」的
// 任务。判据沿用上游的 taskClickKeys 白名单——任务的步骤只有
// click/sendcloud/finish 三种标记时才发通用点击；出现其它步骤类型说明
// 必须由真实行为推进，通用点击既无效也会污染上游计数，因此整条跳过并计入
// Skipped，交由人工处理。
//
// 任务表是状态机：一次点击只代表「这一格被受理」，完成与否必须回读任务表
// 确认（currstep/process 前进或 state=FINISH），与签到一样不信任 code=0。

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	// 云朵中心两个渠道的任务表互不相同，都要读。
	signInMarketMain = "sign_in_3"
	signInMarketMail = "newsign_139mail"

	// 每一步之间的等待：上游给 1.5s 起，服务端回调计数器有延迟。
	taskRoundDelay = 1500 * time.Millisecond
	// 单条任务最多推进 8 轮（上游一致），连续 3 轮没有进展即放弃。
	taskMaxRounds  = 8
	taskStallLimit = 3
)

// SignInTask 是 taskListV3 返回的一项任务。
type SignInTask struct {
	ID          int                       `json:"id"`
	Name        string                    `json:"name"`
	Description string                    `json:"description"`
	State       string                    `json:"state"`
	Status      int                       `json:"status"`
	CurrStep    int                       `json:"currstep"`
	Process     int                       `json:"process"`
	Enable      *int                      `json:"enable"`
	GroupID     string                    `json:"groupid"`
	StepTypeSet []string                  `json:"stepTypeSet"`
	Button      map[string]map[string]any `json:"button"`
	// MarketName 标明这条任务来自哪张任务表，回写时不能混用。
	MarketName string `json:"-"`
}

// Completed 表示服务端已确认任务完成。
//
// 587/588 是多步活动任务：只有 state=FINISH 才算完成，
// 旧版 status 字段对它们不可信（上传计数器会滞后）。
func (t SignInTask) Completed() bool {
	if t.ID == 587 || t.ID == 588 {
		return strings.EqualFold(strings.TrimSpace(t.State), "FINISH")
	}
	if strings.TrimSpace(t.State) != "" {
		return strings.EqualFold(t.State, "FINISH")
	}
	return t.Status == 1 || t.Status == 2
}

// Disabled 表示服务端下架了这条任务。enable 是可选字段，缺省不算禁用。
func (t SignInTask) Disabled() bool { return t.Enable != nil && *t.Enable != 1 }

// Claimable 表示任务已完成且存在可领取的奖励位。
func (t SignInTask) Claimable() bool {
	if !strings.EqualFold(strings.TrimSpace(t.State), "FINISH") {
		return false
	}
	for _, button := range t.Button {
		if boolValue(button["canReceive"]) {
			return true
		}
	}
	return false
}

// ClickKeys 返回这条任务可以安全发出的点击键；返回空表示纯协议做不到。
func (t SignInTask) ClickKeys() []string {
	// 549（通知奖励）只有 canReceive 置位时才能领，未置位时点击无意义。
	if t.ID == 549 {
		seen, canReceive := false, false
		for _, button := range t.Button {
			if value, exists := button["canReceive"]; exists {
				seen = true
				canReceive = canReceive || boolValue(value)
			}
		}
		if seen && !canReceive {
			return nil
		}
	}
	// 409（从固定入口访问云朵中心）分两格：入口 + 二次确认。
	if t.ID == 409 {
		if t.CurrStep > 0 {
			return []string{"task2"}
		}
		return []string{"task", "task2"}
	}
	clickable := false
	for _, stepType := range t.StepTypeSet {
		switch strings.ToLower(strings.TrimSpace(stepType)) {
		case "click":
			clickable = true
		case "sendcloud", "finish":
			// 领奖/收尾格子，不是外部行为，可以随通用点击一起提交。
		default:
			// 出现上传/邮箱/AI 等步骤：必须真实行为推进，通用点击不能代替。
			return nil
		}
	}
	if !clickable {
		return nil
	}
	return []string{"task"}
}

// Label 是日志与结果里用的可读名称。
func (t SignInTask) Label() string {
	name := strings.TrimSpace(t.Name)
	if name == "" {
		name = "任务"
	}
	return fmt.Sprintf("%s(%d)", name, t.ID)
}

// taskHeaders 是任务表那套头：activityId 跟随渠道，appVersion 固定 13.2.5.0。
func (c *Client) taskHeaders(market string) map[string]string {
	headers := c.receiveHeaders()
	headers["activityId"] = market
	headers["appVersion"] = marketAppVersion
	return headers
}

// TaskList 读取一个渠道的任务表。
func (c *Client) TaskList(ctx context.Context, market string) ([]SignInTask, error) {
	if market != signInMarketMain && market != signInMarketMail {
		return nil, fmt.Errorf("不支持的云朵中心渠道：%s", market)
	}
	if err := c.WarmUp(ctx); err != nil {
		return nil, err
	}
	resp, err := c.PostJSON(ctx, c.ep.MobileMarket+"/signin/task/taskListV3", c.taskHeaders(market), map[string]any{
		"marketname":    market,
		"client":        0,
		"clientVersion": marketClientVer,
	}, WithoutRetries(), WithTimeout(20*time.Second))
	if err != nil {
		return nil, fmt.Errorf("读取任务表失败：%w", err)
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return nil, fmt.Errorf("任务表 HTTP %d", resp.Status)
	}
	var envelope struct {
		Code    flexibleCode `json:"code"`
		Message string       `json:"message"`
		Msg     string       `json:"msg"`
		Success bool         `json:"success"`
		Result  []SignInTask `json:"result"`
	}
	if err := json.Unmarshal(resp.Body, &envelope); err != nil {
		return nil, fmt.Errorf("解析任务表失败：%w", err)
	}
	message := firstNonEmpty(envelope.Msg, envelope.Message)
	if !flexibleSuccess(envelope.Code, envelope.Success, message) {
		return nil, fmt.Errorf("任务表返回失败：code=%s %s",
			firstNonEmpty(string(envelope.Code), "missing"), firstNonEmpty(message, "上游未返回原因"))
	}
	if envelope.Result == nil {
		return nil, fmt.Errorf("任务表缺少 result 数组")
	}
	for i := range envelope.Result {
		envelope.Result[i].MarketName = market
	}
	return envelope.Result, nil
}

// ClickTask 登记任务的一步。变更类 GET，禁止重试。
func (c *Client) ClickTask(ctx context.Context, market, key string, id int) error {
	if id <= 0 {
		return fmt.Errorf("任务 ID 必须大于 0")
	}
	target := fmt.Sprintf("%s/signin/task/click?key=%s&id=%d",
		c.ep.MobileMarket, url.QueryEscape(key), id)
	resp, err := c.Get(ctx, target, c.taskHeaders(market), WithoutRetries(), WithTimeout(20*time.Second))
	if err != nil {
		return fmt.Errorf("登记任务失败：%w", err)
	}
	return c.taskEnvelopeError(resp.Status, resp.Body, "登记任务")
}

// ReceiveTaskReward 领取一条任务的奖励。变更类 GET，禁止重试。
func (c *Client) ReceiveTaskReward(ctx context.Context, market string, id int) error {
	if id <= 0 {
		return fmt.Errorf("任务 ID 必须大于 0")
	}
	target := fmt.Sprintf("%s/signin/page/receiveTask?taskId=%d", c.ep.MobileMarket, id)
	resp, err := c.Get(ctx, target, c.taskHeaders(market), WithoutRetries(), WithTimeout(20*time.Second))
	if err != nil {
		return fmt.Errorf("领取任务奖励失败：%w", err)
	}
	return c.taskEnvelopeError(resp.Status, resp.Body, "领取任务奖励")
}

func (c *Client) taskEnvelopeError(status int, body []byte, action string) error {
	if status < 200 || status >= 300 {
		return fmt.Errorf("%s HTTP %d", action, status)
	}
	var envelope struct {
		Code    flexibleCode `json:"code"`
		Message string       `json:"message"`
		Msg     string       `json:"msg"`
		Success bool         `json:"success"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return fmt.Errorf("解析%s响应失败：%w", action, err)
	}
	message := firstNonEmpty(envelope.Msg, envelope.Message)
	if !flexibleSuccess(envelope.Code, envelope.Success, message) {
		return fmt.Errorf("%s失败：code=%s %s", action,
			firstNonEmpty(string(envelope.Code), "missing"), firstNonEmpty(message, "上游未返回原因"))
	}
	return nil
}

// TaskOptions 控制任务表这一轮做哪些事。
type TaskOptions struct {
	Claim bool          // 领取已完成任务的奖励
	Act   bool          // 执行纯协议任务（点击推进）
	Delay time.Duration // 每轮等待，0 用 taskRoundDelay
}

// TaskRun 是一次任务表运行的汇总。
type TaskRun struct {
	Claimed int      // 领到奖励的任务数
	Done    []string // 本轮服务端确认完成的任务
	Pending []string // 本轮未能确认完成的任务
	Skipped int      // 需要真实行为、跳过的任务数
	Issues  []string // 逐条问题说明
}

// Summary 生成一行可读结论。
func (r *TaskRun) Summary() string {
	if r == nil {
		return ""
	}
	parts := make([]string, 0, 3)
	if r.Claimed > 0 {
		parts = append(parts, fmt.Sprintf("任务奖励 %d 项", r.Claimed))
	}
	if len(r.Done) > 0 {
		parts = append(parts, fmt.Sprintf("任务完成 %d 项", len(r.Done)))
	}
	if len(r.Pending) > 0 {
		parts = append(parts, fmt.Sprintf("任务未确认 %d 项", len(r.Pending)))
	}
	return strings.Join(parts, "，")
}

// RunTaskTable 依次处理两个渠道的任务表：先领已完成任务的奖励，再推进纯协议任务。
func (c *Client) RunTaskTable(ctx context.Context, opts TaskOptions) (*TaskRun, error) {
	run := &TaskRun{}
	if !opts.Claim && !opts.Act {
		return run, nil
	}
	if err := c.WarmUp(ctx); err != nil {
		return run, err
	}
	delay := opts.Delay
	if delay <= 0 {
		delay = taskRoundDelay
	}
	for _, market := range []string{signInMarketMain, signInMarketMail} {
		if err := ctx.Err(); err != nil {
			return run, err
		}
		tasks, err := c.TaskList(ctx, market)
		if err != nil {
			if market == signInMarketMail {
				// 邮箱任务表缺失不影响主渠道，记一条说明继续。
				run.Issues = append(run.Issues, "邮箱任务表读取失败："+err.Error())
				continue
			}
			return run, fmt.Errorf("读取任务表失败：%w", err)
		}
		if opts.Claim {
			c.claimTaskRewards(ctx, market, tasks, run)
		}
		if !opts.Act {
			continue
		}
		// 领奖会改变任务状态，推进前重新读一次，避免基于旧快照点击。
		if latest, err := c.TaskList(ctx, market); err == nil {
			tasks = latest
		}
		for _, task := range tasks {
			if err := ctx.Err(); err != nil {
				return run, err
			}
			c.advanceTask(ctx, market, task, run, delay)
		}
	}
	return run, nil
}

// claimTaskRewards 领取「已完成但没点领取」的任务奖励。
func (c *Client) claimTaskRewards(ctx context.Context, market string, tasks []SignInTask, run *TaskRun) {
	for _, task := range tasks {
		if err := ctx.Err(); err != nil {
			return
		}
		switch {
		case (task.ID == 1003 || task.ID == 1021) && task.Claimable():
			// V3 的这两个领奖位走 receiveTask，不出现在 receiveList 里。
		case task.State == "" && task.Status == 1 && !(market == signInMarketMain && (task.ID == 587 || task.ID == 588)):
			// 旧版 status=1 表示完成未领取；587/588 的 status 不可信，必须走 state。
		default:
			continue
		}
		if err := c.ReceiveTaskReward(ctx, market, task.ID); err != nil {
			run.Issues = append(run.Issues, task.Label()+" 领奖失败："+err.Error())
			continue
		}
		run.Claimed++
		_ = sleepContext(ctx, 300*time.Millisecond)
	}
}

// advanceTask 用通用点击推进一条纯协议任务，每轮都回读确认。
func (c *Client) advanceTask(ctx context.Context, market string, task SignInTask, run *TaskRun, delay time.Duration) {
	if task.ID <= 0 || task.Completed() || task.Disabled() {
		return
	}
	keys := task.ClickKeys()
	if len(keys) == 0 {
		// 需要上传/AI/邮箱回调等真实行为：纯协议做不到，交给人工。
		run.Skipped++
		return
	}
	label := task.Label()
	stalled := 0
	for round := 0; round < taskMaxRounds; round++ {
		if err := ctx.Err(); err != nil {
			return
		}
		if task.Completed() {
			run.Done = append(run.Done, label)
			return
		}
		for _, key := range keys {
			if err := c.ClickTask(ctx, market, key, task.ID); err != nil {
				run.Issues = append(run.Issues, label+" "+err.Error())
				run.Pending = append(run.Pending, label)
				return
			}
		}
		if err := sleepContext(ctx, delay); err != nil {
			return
		}
		current, err := c.findTask(ctx, market, task.ID)
		if err != nil {
			run.Issues = append(run.Issues, label+" 完成状态查询失败："+err.Error())
			run.Pending = append(run.Pending, label)
			return
		}
		if current == nil {
			// 任务从列表消失：既不能当完成，也不能当失败。
			run.Issues = append(run.Issues, label+" 已从任务表消失，无法确认完成")
			run.Pending = append(run.Pending, label)
			return
		}
		if current.Completed() {
			run.Done = append(run.Done, label)
			return
		}
		if current.CurrStep > task.CurrStep || current.Process > task.Process {
			stalled = 0
		} else {
			stalled++
		}
		task = *current
		keys = task.ClickKeys()
		if len(keys) == 0 {
			break
		}
		if stalled >= taskStallLimit {
			break
		}
	}
	run.Pending = append(run.Pending, label)
}

// findTask 在当前渠道任务表里按 ID 找一条任务；找不到返回 nil, nil。
func (c *Client) findTask(ctx context.Context, market string, id int) (*SignInTask, error) {
	tasks, err := c.TaskList(ctx, market)
	if err != nil {
		return nil, err
	}
	for i := range tasks {
		if tasks[i].ID == id {
			return &tasks[i], nil
		}
	}
	return nil, nil
}
