package caiyun

// 云朵中心任务表（纯协议子集）。
//
// 上游把签到页当成一个小任务中心：签到本身只是其中一项，另外还有
// 「任务表」——每天点一下就能拿云朵的浏览/入口类任务。这里移植的是
// 其中**只靠协议就能完成**的那一部分：
//
//	POST /ycloud/signin/page/doTaskPost         注册任务中心设备（点击前置）
//	POST /ycloud/signin/task/taskListV3         读任务表（m 域，扁平数组）
//	POST /ycloud/signin/task/taskListV2         读旧版分组表（beiyong1 等五组）
//	GET  /ycloud/signin/task/click?key=&id=     登记一步
//	GET  /ycloud/signin/page/receiveTask?taskId= 领取任务奖励
//
// 任务表的读取顺序与上游一致：先读两个渠道的 V3；主渠道 V3 成功后**必须**
// 再读一次 beiyong1 临时组，同 ID 以临时组的状态为准；主渠道 V3 整体失败时
// 回退到 V2 的五组（beiyong1/cloudEmail/time/day/month）。邮箱渠道失败只
// 影响它自己。
//
// 明确不做：上传、AI 相机、分享、邮箱回调、笔记等需要「真实用户行为」的
// 任务。判据沿用上游的 taskClickKeys 白名单——任务的步骤只有
// click/sendcloud/finish 三种标记时才发通用点击；出现其它步骤类型说明
// 必须由真实行为推进，通用点击既无效也会污染上游计数，因此整条跳过并计入
// Skipped，交由人工处理。105（绑定公众号）与 478（随机云朵）有专用键，
// 1021（邮件通知奖励）上游内置跳过，三者都不走通用白名单。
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
	// 临时活动任务组：V3 之后必须再读一次，组内状态覆盖同 ID 的 V3 记录。
	taskTemporaryGroup = "beiyong1"
)

// taskV2Groups 对应上游 taskListV2Groups：V3 不可用时按这五组回退。
var taskV2Groups = []string{"beiyong1", "cloudEmail", "time", "day", "month"}

// taskRandomCloudTaskIDs 是服务端用专用键登记的「随机云朵」任务：
// 首格发 randomCloudTask，之后才退回通用 task。
var taskRandomCloudTaskIDs = map[int]bool{478: true}

// taskBuiltinSkipIDs 是上游内置跳过的任务：它们的推进由独立模块负责，
// 通用点击代替不了每日设备状态，点了只会污染上游计数。
var taskBuiltinSkipIDs = map[int]string{
	1021: "邮件通知奖励由消息推送奖励模块处理",
}

// taskRealActionIDs 是上游 handleSpecialTask 会先执行上传/分享/AI/笔记等
// 真实行为的任务。它们的 stepTypeSet 往往只含 sendcloud/click，单看步骤
// 类型会被误判成纯点击任务，因此必须按任务 ID 排除。
// 409 仍保留现有的 task/task2 点击路径，属于已知且单独记录的差异。
var taskRealActionIDs = map[int]bool{
	106: true, 107: true, 110: true, 113: true,
	319: true, 431: true, 434: true, 522: true, 547: true,
	585: true, 587: true, 588: true, 589: true,
	604: true, 609: true, 614: true, 615: true, 616: true, 617: true, 618: true,
	1003: true, 1005: true, 1017: true, 1028: true, 1055: true, 1057: true, 1075: true,
	1080: true, 1081: true, 1082: true, 1083: true, 1084: true,
}

// taskRealActionNames 对应上游按任务名识别的 AI/相册类真实行为任务。
var taskRealActionNames = []string{
	"AI工作台", "智能消除", "AI相机", "拍照问AI",
	"AI助手对话", "灵犀对话", "欢乐瞬间", "团圆照",
}

// RequiresRealAction 表示任务需要真实用户行为推进，纯协议点击无法完成。
func (t SignInTask) RequiresRealAction() bool {
	if taskRealActionIDs[t.ID] {
		return true
	}
	name := strings.TrimSpace(t.Name)
	for _, keyword := range taskRealActionNames {
		if strings.Contains(name, keyword) {
			return true
		}
	}
	return false
}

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
	// Group 是旧版分组表的分组名（beiyong1/cloudEmail/…）；V3 任务为空。
	Group string `json:"-"`
}

// HasStep 判断任务是否声明了某个步骤类型（大小写不敏感）。
func (t SignInTask) HasStep(step string) bool {
	for _, item := range t.StepTypeSet {
		if strings.EqualFold(strings.TrimSpace(item), step) {
			return true
		}
	}
	return false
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
	// 105「绑定公众号」没有协议侧动作；用户手动绑定后，下一轮发
	// wechatbinding 就能被服务端收单（上游同样每轮都发这个键）。
	if t.ID == 105 {
		return []string{"wechatbinding"}
	}
	if t.HasStep("wechatbinding") {
		return []string{"task", "wechatbinding"}
	}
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
	// 478 这类随机云朵任务首格必须发专用键，之后才回到通用 task。
	if taskRandomCloudTaskIDs[t.ID] {
		if t.CurrStep == 0 {
			return []string{"randomCloudTask"}
		}
		return []string{"task"}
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
	// 预热失败只影响活动页轨迹，不应阻断任务表读取。
	_ = c.WarmUp(ctx)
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

// legacyMarketURL 是旧版任务表所在的 PC 市场域名。它只在邮箱渠道 V3
// 读取失败时作为回退，不能拿 m 域地址替换。
var legacyMarketURL = "https://caiyun.feixin.10086.cn/market"

// taskListLegacy 读取旧版任务表（GET /signin/task/taskList），返回按分组
// 汇总的任务。上游只在邮箱渠道 V3 失败时使用它。
func (c *Client) taskListLegacy(ctx context.Context, market string) ([]SignInTask, error) {
	target := fmt.Sprintf("%s/signin/task/taskList?marketname=%s&clientVersion=%s",
		legacyMarketURL, url.QueryEscape(market), url.QueryEscape(marketClientVer))
	resp, err := c.Get(ctx, target, c.marketHeaders(), WithoutRetries(), WithTimeout(20*time.Second))
	if err != nil {
		return nil, fmt.Errorf("读取邮箱旧版任务表失败：%w", err)
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return nil, fmt.Errorf("邮箱旧版任务表 HTTP %d", resp.Status)
	}
	var envelope struct {
		Code    flexibleCode            `json:"code"`
		Message string                  `json:"message"`
		Msg     string                  `json:"msg"`
		Success bool                    `json:"success"`
		Result  map[string][]SignInTask `json:"result"`
	}
	if err := json.Unmarshal(resp.Body, &envelope); err != nil {
		return nil, fmt.Errorf("解析邮箱旧版任务表失败：%w", err)
	}
	message := firstNonEmpty(envelope.Msg, envelope.Message)
	if !flexibleSuccess(envelope.Code, envelope.Success, message) {
		return nil, fmt.Errorf("邮箱旧版任务表返回失败：code=%s %s",
			firstNonEmpty(string(envelope.Code), "missing"), firstNonEmpty(message, "上游未返回原因"))
	}
	out := make([]SignInTask, 0, 8)
	for group, tasks := range envelope.Result {
		for i := range tasks {
			tasks[i].MarketName = market
			tasks[i].Group = group
			out = append(out, tasks[i])
		}
	}
	return out, nil
}

// TaskListV2 读取旧版任务表的一个分组（/signin/task/taskListV2）。
//
// 上游在 V3 成功后仍会再读一次 beiyong1（临时活动组），V3 整体不可用时
// 则按五组回退。请求头只有活动页那套（不带 activityId 之外的差异），
// 请求体没有 client 字段，这点与 V3 不同。
func (c *Client) TaskListV2(ctx context.Context, group string) ([]SignInTask, error) {
	group = strings.TrimSpace(group)
	if group == "" {
		return nil, fmt.Errorf("任务分组不能为空")
	}
	resp, err := c.PostJSON(ctx, c.ep.MobileMarket+"/signin/task/taskListV2", c.receiveHeaders(), map[string]any{
		"marketname":    signInMarketMain,
		"clientVersion": marketClientVer,
		"group":         group,
	}, WithoutRetries(), WithTimeout(20*time.Second))
	if err != nil {
		return nil, fmt.Errorf("读取任务分组 %s 失败：%w", group, err)
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return nil, fmt.Errorf("任务分组 %s HTTP %d", group, resp.Status)
	}
	var envelope struct {
		Code    flexibleCode            `json:"code"`
		Message string                  `json:"message"`
		Msg     string                  `json:"msg"`
		Success bool                    `json:"success"`
		Result  map[string][]SignInTask `json:"result"`
	}
	if err := json.Unmarshal(resp.Body, &envelope); err != nil {
		return nil, fmt.Errorf("解析任务分组 %s 失败：%w", group, err)
	}
	message := firstNonEmpty(envelope.Msg, envelope.Message)
	if !flexibleSuccess(envelope.Code, envelope.Success, message) {
		return nil, fmt.Errorf("任务分组 %s 返回失败：code=%s %s", group,
			firstNonEmpty(string(envelope.Code), "missing"), firstNonEmpty(message, "上游未返回原因"))
	}
	if envelope.Result == nil {
		return nil, fmt.Errorf("任务分组 %s 缺少 result 对象", group)
	}
	tasks := envelope.Result[group]
	for i := range tasks {
		tasks[i].MarketName = signInMarketMain
		tasks[i].Group = group
	}
	return tasks, nil
}

// RegisterTaskDevice 复刻上游 registerTaskDevice：
// POST /signin/page/doTaskPost {client:"app",deviceId}。不注册会导致部分
// 任务点击被拒，因此放在任务表运行的最前面。
func (c *Client) RegisterTaskDevice(ctx context.Context) error {
	deviceID := strings.TrimSpace(c.deviceID)
	if deviceID == "" {
		return fmt.Errorf("任务中心注册缺少设备标识")
	}
	resp, err := c.PostJSON(ctx, c.ep.MobileMarket+"/signin/page/doTaskPost",
		c.taskHeaders(signInMarketMain), map[string]any{
			"client":   "app",
			"deviceId": deviceID,
		}, WithoutRetries(), WithTimeout(20*time.Second))
	if err != nil {
		return fmt.Errorf("任务中心设备注册失败：%w", err)
	}
	return c.taskEnvelopeError(resp.Status, resp.Body, "任务中心设备注册")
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
	// StallStep 是「每停滞一轮」额外等待的时间，0 用 1s（上游 waitForTask 口径）。
	StallStep time.Duration
}

// TaskRun 是一次任务表运行的汇总。
type TaskRun struct {
	Claimed int      // 领到奖励的任务数
	Done    []string // 本轮服务端确认完成的任务
	Pending []string // 本轮未能确认完成的任务
	Skipped int      // 需要真实行为或内置跳过、本轮未推进的任务数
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

// RunTaskTable 是任务表的一整轮：注册设备 → 读全量任务 → 领奖 → 推进 →
// 再领一次奖。顺序与上游 TaskListTask.Run 一致（两次 receiveCompletedTaskRewards
// 分别覆盖历史完成与本轮刚完成的任务）。
func (c *Client) RunTaskTable(ctx context.Context, opts TaskOptions) (*TaskRun, error) {
	run := &TaskRun{}
	if !opts.Claim && !opts.Act {
		return run, nil
	}
	if err := c.WarmUp(ctx); err != nil {
		run.Issues = append(run.Issues, "预热失败："+err.Error())
	}
	// 上游 registerTaskDevice：不注册会让部分任务点击被拒。失败只记提示，
	// 因为历史上这条注册失败也不阻断整轮。
	if err := c.RegisterTaskDevice(ctx); err != nil {
		run.Issues = append(run.Issues, err.Error())
	}
	delay := opts.Delay
	if delay <= 0 {
		delay = taskRoundDelay
	}
	stallStep := opts.StallStep
	if stallStep <= 0 {
		stallStep = time.Second
	}

	items, err := c.fetchAllTasks(ctx, run)
	if err != nil {
		return run, err
	}
	// 1. 先领已完成未领取的奖励（上游第一次 receiveCompletedTaskRewards）。
	if opts.Claim {
		c.claimTaskRewards(ctx, items, run)
	}
	if !opts.Act {
		return run, nil
	}

	// 2. 领过奖才需要重读：领奖会改变任务状态，避免基于旧快照点击。
	if opts.Claim {
		if latest, latestErr := c.fetchAllTasks(ctx, run); latestErr == nil {
			items = latest
		}
	}
	for _, item := range items {
		if err := ctx.Err(); err != nil {
			return run, err
		}
		c.advanceTask(ctx, item, run, delay, stallStep)
	}

	// 3. 再领一次：覆盖本轮刚点完成的任务（上游第二次 receiveCompletedTaskRewards）。
	if opts.Claim {
		if latest, latestErr := c.fetchAllTasks(ctx, run); latestErr == nil {
			items = latest
		}
		c.claimTaskRewards(ctx, items, run)
	}
	return run, nil
}

// taskItem 是一条任务加上它的来源：V3 渠道（Group 为空）或旧版分组。
type taskItem struct {
	Task   SignInTask
	Market string
	Group  string
	Legacy bool
}

// fetchAllTasks 按上游 fetchAllTaskItems 的顺序汇总任务表：
// 两张 V3 表 → 主渠道再合并 beiyong1 临时组 → 主渠道 V3 失败时回退 V2 五组。
func (c *Client) fetchAllTasks(ctx context.Context, run *TaskRun) ([]taskItem, error) {
	items := make([]taskItem, 0, 32)
	seen := make(map[string]int)
	add := func(market, group string, task SignInTask) {
		task.MarketName = market
		task.Group = group
		key := fmt.Sprintf("%s/%d", market, task.ID)
		if index, exists := seen[key]; exists {
			// 临时组的状态更新：后续读取以它为准。
			if group == taskTemporaryGroup {
				items[index] = taskItem{Task: task, Market: market, Group: group}
			}
			return
		}
		seen[key] = len(items)
		items = append(items, taskItem{Task: task, Market: market, Group: group})
	}

	for _, market := range []string{signInMarketMain, signInMarketMail} {
		tasks, err := c.TaskList(ctx, market)
		if err != nil {
			if market == signInMarketMail {
				// 邮箱渠道 V3 失败时回退旧版 taskList；再失败才跳过。
				run.Issues = append(run.Issues, "邮箱任务表读取失败："+err.Error())
				legacy, legacyErr := c.taskListLegacy(ctx, market)
				if legacyErr != nil {
					run.Issues = append(run.Issues, "邮箱旧版任务表回退失败："+legacyErr.Error())
					continue
				}
				for _, task := range legacy {
					task.MarketName = market
					items = append(items, taskItem{Task: task, Market: market, Group: task.Group, Legacy: true})
				}
				continue
			}
			// 主渠道 V3 整体不可用：回退 V2 五组，任一失败即整轮失败。
			run.Issues = append(run.Issues, "主渠道 V3 任务表不可用，已回退旧版分组："+err.Error())
			for _, group := range taskV2Groups {
				groupTasks, groupErr := c.TaskListV2(ctx, group)
				if groupErr != nil {
					return nil, fmt.Errorf("回退旧版任务表失败（%s）：%w", group, groupErr)
				}
				for _, task := range groupTasks {
					add(market, group, task)
				}
			}
			continue
		}
		for _, task := range tasks {
			add(market, "", task)
		}
		if market == signInMarketMain {
			// 临时活动组与 V3 合并处理；读不到视为整轮失败（上游同样如此）。
			temporary, tempErr := c.TaskListV2(ctx, taskTemporaryGroup)
			if tempErr != nil {
				return nil, fmt.Errorf("获取临时任务列表失败：%w", tempErr)
			}
			for _, task := range temporary {
				add(market, taskTemporaryGroup, task)
			}
		}
	}
	return items, nil
}

// claimTaskRewards 领取「已完成但没点领取」的任务奖励。
func (c *Client) claimTaskRewards(ctx context.Context, items []taskItem, run *TaskRun) {
	for _, item := range items {
		if err := ctx.Err(); err != nil {
			return
		}
		task := item.Task
		switch {
		case (task.ID == 1003 || task.ID == 1021) && task.Claimable():
			// V3 的这两个领奖位走 receiveTask，不出现在 receiveList 里。
		case task.State == "" && task.Status == 1 && !(item.Market == signInMarketMain && (task.ID == 587 || task.ID == 588)):
			// 旧版 status=1 表示完成未领取；587/588 的 status 不可信，必须走 state。
		default:
			continue
		}
		if err := c.ReceiveTaskReward(ctx, item.Market, task.ID); err != nil {
			run.Issues = append(run.Issues, task.Label()+" 领奖失败："+err.Error())
			continue
		}
		// receiveTask 的 code=0 只代表请求被受理；必须回读任务表确认待领位消失。
		current, readErr := c.findTaskIn(ctx, item, task.ID)
		if readErr != nil {
			run.Issues = append(run.Issues, task.Label()+" 领奖后回读失败："+readErr.Error())
			run.Pending = append(run.Pending, task.Label())
			continue
		}
		if current != nil && current.Claimable() {
			run.Issues = append(run.Issues, task.Label()+" 领奖后仍可领取")
			run.Pending = append(run.Pending, task.Label())
			continue
		}
		run.Claimed++
		_ = sleepContext(ctx, 300*time.Millisecond)
	}
}

// advanceTask 用通用点击推进一条纯协议任务，每轮都回读确认。
func (c *Client) advanceTask(ctx context.Context, item taskItem, run *TaskRun, delay, stallStep time.Duration) {
	task := item.Task
	if task.ID <= 0 || task.Completed() || task.Disabled() {
		return
	}
	if reason, skip := taskBuiltinSkipIDs[task.ID]; skip {
		// 上游内置跳过：这类任务由独立模块推进，通用点击会污染计数。
		_ = reason
		run.Skipped++
		return
	}
	if task.RequiresRealAction() {
		// 上传/分享/AI/笔记类任务必须先完成真实行为，通用点击既无效也会污染计数。
		run.Skipped++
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
			if err := c.ClickTask(ctx, item.Market, key, task.ID); err != nil {
				run.Issues = append(run.Issues, label+" "+err.Error())
				run.Pending = append(run.Pending, label)
				return
			}
		}
		// 上游 waitForTask：1.5s 起，每停滞一轮多等 1s，给服务端回调留时间。
		if err := sleepContext(ctx, delay+time.Duration(stalled)*stallStep); err != nil {
			return
		}
		current, err := c.findTaskIn(ctx, item, task.ID)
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

// findTaskIn 按任务来源回读状态：旧版分组走 taskListV2，V3 走对应渠道。
func (c *Client) findTaskIn(ctx context.Context, item taskItem, id int) (*SignInTask, error) {
	var tasks []SignInTask
	var err error
	switch {
	case item.Legacy:
		tasks, err = c.taskListLegacy(ctx, item.Market)
	case item.Group != "":
		tasks, err = c.TaskListV2(ctx, item.Group)
	default:
		tasks, err = c.TaskList(ctx, item.Market)
	}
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
