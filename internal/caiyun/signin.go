package caiyun

// 签到接口（云朵中心 / ycloud）。
//
// 上游把「签到」拆成两个 GET：
//
//	GET /ycloud/signin/page/infoV3?client=app      读今日状态与云朵余额
//	GET /ycloud/signin/page/startSignIn?client=app 真正签到（变更类 GET，禁止重试）
//
// 另外有一套 visitlog 埋点，用来把「活动页访问轨迹」补齐；这属于风控侧的
// 前置条件，签到前打一遍可以显著减少被判定为脚本的比例。

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// 签到前预热的埋点关键字，与活动页 JS 触发的一致。
var warmUpKeywords = []string{
	"newsignin_index_pv",
	"newsignin_index_client",
	"newsignin_index_app_client",
	"newsignin_index_cookie_login",
	"newsignin_index_cookie",
	"newsignin_index_app_cookie_login",
}

// CalendarDay 是签到日历里的一天。
type CalendarDay struct {
	Today  bool `json:"t"`
	Signed any  `json:"s"`
}

// ReceiveItem 是待领取的云朵奖励。
type ReceiveItem struct {
	CloudNum  int   `json:"cloudNum"`
	CloudType int   `json:"cloudType"`
	RecordID  int64 `json:"recordId"`
	CloudID   int64 `json:"cloudId"`
}

// SignInResult 是 infoV3 / startSignIn 共用的业务体。
//
// 补签相关字段（CurMonthBackup / CurMonthBackupTaskAccept /
// CurMonthBackupSignAccept）只有在「本月有漏签」时才有意义：
// 上游用 CurMonthBackupTaskAccept 表示可做补签任务、CurMonthBackupSignAccept
// 表示可直接补签。当前插件不做补签动作，但必须先解析出来，
// 否则补签入口的可用性永远读不到（也就无法判断该不该做）。
type SignInResult struct {
	TodaySignIn    bool          `json:"todaySignIn"`
	SignInPoints   int           `json:"signInPoints"`
	Total          int           `json:"total"`
	ToReceive      int           `json:"toReceive"`
	ReceiveList    []ReceiveItem `json:"receiveList"`
	NextMonthGet   int           `json:"nextMonthGet"`
	CurMonthBackup bool          `json:"curMonthBackup"`
	// CurMonthBackupTaskAccept / CurMonthBackupSignAccept 是补签入口的两个开关。
	CurMonthBackupTaskAccept bool          `json:"curMonthBackupTaskAccept"`
	CurMonthBackupSignAccept bool          `json:"curMonthBackupSignAccept"`
	Cal                      []CalendarDay `json:"cal"`
}

// BackupAvailable 表示本月存在尚未处理的补签入口。
func (r SignInResult) BackupAvailable() bool {
	return r.CurMonthBackup || r.CurMonthBackupTaskAccept || r.CurMonthBackupSignAccept
}

// TodaySigned 判断今天是否已签到：以 todaySignIn 为主，日历标记作为补证。
func (r SignInResult) TodaySigned() bool {
	if r.TodaySignIn {
		return true
	}
	for _, day := range r.Cal {
		if day.Today && boolValue(day.Signed) {
			return true
		}
	}
	return false
}

// SignInState 是上游响应加上归一化后的状态。
type SignInState struct {
	Code    string
	Message string
	Success bool
	Result  SignInResult
}

type signInEnvelope struct {
	Code    *int         `json:"code"`
	Message string       `json:"message"`
	Msg     string       `json:"msg"`
	Success bool         `json:"success"`
	Result  SignInResult `json:"result"`
}

// SignInInfo 读取签到状态与云朵余额。
func (c *Client) SignInInfo(ctx context.Context) (*SignInState, error) {
	return c.signInPage(ctx, "infoV3")
}

// StartSignIn 执行签到。这是变更类 GET：超时可能已经生效，因此禁止自动重试。
func (c *Client) StartSignIn(ctx context.Context) (*SignInState, error) {
	return c.signInPage(ctx, "startSignIn")
}

func (c *Client) signInPage(ctx context.Context, page string) (*SignInState, error) {
	target := fmt.Sprintf("%s/signin/page/%s?client=app", c.ep.MobileMarket, page)
	options := []RequestOption{WithTimeout(20 * time.Second)}
	if page == "startSignIn" {
		options = append(options, WithoutRetries())
	}
	resp, err := c.Get(ctx, target, c.receiveHeaders(), options...)
	if err != nil {
		return nil, fmt.Errorf("请求签到接口 %s 失败: %w", page, err)
	}
	if resp.Status != 200 {
		return nil, fmt.Errorf("签到接口 %s HTTP %d", page, resp.Status)
	}
	var envelope signInEnvelope
	if err := json.Unmarshal(resp.Body, &envelope); err != nil {
		return nil, fmt.Errorf("解析签到响应失败: %w", err)
	}
	state := &SignInState{
		Code:    codeText(envelope.Code),
		Message: firstNonEmpty(envelope.Msg, envelope.Message),
		Result:  envelope.Result,
	}
	state.Success = successIntCode(envelope.Code) || envelope.Success ||
		strings.EqualFold(strings.TrimSpace(state.Message), "success")
	return state, nil
}

// WarmUp 复刻活动页的进入动作：先访问入口页，再补 6 条访问埋点。
// 失败不影响签到本身，由调用方决定是否只记一条告警。
func (c *Client) WarmUp(ctx context.Context) error {
	if c.warmUp || !c.warmUpEnabled {
		return nil
	}
	pageURL := c.PortalURL()
	resp, err := c.Get(ctx, pageURL, c.marketHeaders(), WithTimeout(20*time.Second))
	if err != nil {
		return fmt.Errorf("访问签到入口失败: %w", err)
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return fmt.Errorf("访问签到入口 HTTP %d", resp.Status)
	}
	for _, keyword := range warmUpKeywords {
		if err := ctx.Err(); err != nil {
			return err
		}
		c.journaling(ctx, keyword)
	}
	c.warmUp = true
	return nil
}

// journaling 上报一条访问埋点（module=uservisit）。
func (c *Client) journaling(ctx context.Context, keyword string) {
	if strings.TrimSpace(keyword) == "" {
		return
	}
	payload := fmt.Sprintf("module=uservisit&optkeyword=%s&sourceid=%s&marketName=sign_in_3",
		url.QueryEscape(keyword), url.QueryEscape(c.sourceID))
	headers := c.marketHeaders()
	_, _ = c.PostForm(ctx, c.ep.Journaling, headers, payload, WithTimeout(10*time.Second))
}

// marketHeaders 是活动页那套头：Referer 必须是带票的入口页。
func (c *Client) marketHeaders() map[string]string {
	headers := map[string]string{
		"User-Agent":       c.userAgent,
		"Accept":           "*/*",
		"Origin":           "https://m.mcloud.139.com",
		"X-Requested-With": "com.chinamobile.mcloud",
		"Referer":          c.PortalURL(),
	}
	if c.jwtToken != "" {
		headers["jwtToken"] = c.jwtToken
		headers["jwttoken"] = c.jwtToken
	}
	return headers
}

// receiveHeaders 是签到中心专用头，比活动页多三个业务标识。
func (c *Client) receiveHeaders() map[string]string {
	headers := c.marketHeaders()
	headers["showLoading"] = "true"
	headers["appVersion"] = marketAppVersion
	headers["activityId"] = "sign_in_3"
	headers["Cache-Control"] = "no-cache"
	if c.deviceID != "" {
		headers["deviceId"] = c.deviceID
	}
	return headers
}

func successIntCode(code *int) bool { return code != nil && *code == 0 }

func codeText(code *int) string {
	if code == nil {
		return "missing"
	}
	return fmt.Sprintf("%d", *code)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func boolValue(v any) bool {
	switch value := v.(type) {
	case bool:
		return value
	case int:
		return value != 0
	case int64:
		return value != 0
	case float64:
		return int(value) != 0
	case json.Number:
		n, err := value.Int64()
		return err == nil && n != 0
	case string:
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "1", "true", "yes":
			return true
		}
	}
	return false
}
