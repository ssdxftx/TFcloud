package caiyun

// 云朵领取（云朵中心 receiveV3）。
//
// 签到只把云朵记进签到页的「待领列表」，真正入账还要再调一次领取：
//
//	GET  /ycloud/signin/page/infoV3?client=app   读出待领列表与余额
//	POST /ycloud/signin/page/receiveV3           {client,cloudId,cloudType,deviceId}
//	GET  /ycloud/signin/page/infoV3?client=app   回读确认（记录消失 + 余额增加）
//
// 三条纪律（与上游一致）：
//  1. 逐条领取、每条都回读：批量领取无法定位是哪一条失败；
//  2. 变更请求绝不重放：超时、空回包、业务异常都记为「结果待确认」，不重试；
//  3. 回包自报的 receive/total 必须与回读到的余额、待领列表对得上，
//     否则只记「待确认」，不记「已到账」。
//
// 领取请求要额外带 isDeviceId:true：服务端用它确认 deviceId 是真实的
// App 设备而不是复用的老设备。cloudType!=0 的记录（活动/聚合条目）不属于
// 单条领取通道，直接跳过。

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	// 单次运行的领取上限：防止上游返回异常长列表时无限循环。
	maxCloudClaimsPerRun = 200
	// 领取入口埋点：上游在领云朵前补一条 receive_type 访问记录。
	receiveWarmUpKeyword = "newsignin_index_receive_type"
)

// CloudClaim 是一次领取运行的结果。
type CloudClaim struct {
	Claimed     int      // 已确认到账的记录数
	Received    int      // 实际到账云朵
	Total       int      // 领取后的余额
	ToReceive   int      // 领取后仍待领取的云朵
	AppRequired bool     // 上游要求改为 App 内领取（614/615）
	Issues      []string // 未确认项，逐条说明原因
}

// Summary 生成一行可读结论，供插件拼进签到消息。
func (c *CloudClaim) Summary() string {
	if c == nil {
		return ""
	}
	switch {
	case c.AppRequired:
		return fmt.Sprintf("云朵需在 App 内领取（待领 %d）", c.ToReceive)
	case c.Claimed > 0:
		if c.ToReceive > 0 {
			return fmt.Sprintf("领取 %d 云朵（%d 项），仍待领 %d", c.Received, c.Claimed, c.ToReceive)
		}
		return fmt.Sprintf("领取 %d 云朵（%d 项）", c.Received, c.Claimed)
	case c.ToReceive > 0:
		return fmt.Sprintf("待领 %d 云朵", c.ToReceive)
	default:
		return ""
	}
}

// RewardID 返回一条待领记录的可领取 ID：优先 recordId，退化为 cloudId。
func (item ReceiveItem) RewardID() int64 {
	if item.RecordID > 0 {
		return item.RecordID
	}
	return item.CloudID
}

// PrepareReceive 在标准预热之后补一条「领取入口」埋点，复刻上游
// prepareSignInCenterSession(true)：入口页 + 6 条常规埋点 + receive_type。
//
// 如果账号设置关掉了预热，这里也不补——设置优先于流程完整性，
// 领取本身照常进行。
func (c *Client) PrepareReceive(ctx context.Context) error {
	if c.receiveWarmUp {
		return nil
	}
	// 预热只影响风控观感，失败不应阻断真实领取；与上游忽略预热错误一致。
	if err := c.WarmUp(ctx); err == nil {
		if c.warmUpEnabled {
			c.journaling(ctx, receiveWarmUpKeyword)
		}
		c.receiveWarmUp = true
	}
	return nil
}

// ClaimCloud 逐条领取当前待领云朵，并逐条回读确认。
//
// 返回的 *CloudClaim 在「已经读到待领状态」之后总是非空：
// 单条失败写进 Issues，不打断其余记录的领取；只有连初始状态都读不到时才返回 error。
func (c *Client) ClaimCloud(ctx context.Context) (*CloudClaim, error) {
	if err := c.PrepareReceive(ctx); err != nil {
		return nil, fmt.Errorf("准备领取会话失败：%w", err)
	}
	deviceID := strings.TrimSpace(c.deviceID)
	if deviceID == "" {
		// 设备标识缺失时上游会把请求当异常设备，宁可不上。
		return nil, fmt.Errorf("领取云朵缺少设备标识")
	}

	before, err := c.SignInInfo(ctx)
	if err != nil {
		return nil, fmt.Errorf("领取前云朵信息查询失败：%w", err)
	}
	if !before.Success {
		return nil, fmt.Errorf("领取前云朵信息查询失败：%s", firstNonEmpty(before.Message, "code="+before.Code))
	}
	if before.Result.ReceiveList == nil {
		return nil, fmt.Errorf("领取前云朵信息缺少待领列表")
	}

	current := before
	claim := &CloudClaim{Total: before.Result.Total, ToReceive: before.Result.ToReceive}
	seen := make(map[int64]bool)

	for _, item := range before.Result.ReceiveList {
		if err := ctx.Err(); err != nil {
			return claim, err
		}
		id := item.RewardID()
		// cloudType!=0 是活动/聚合条目，不属于单条领取通道。
		if item.CloudType != 0 || id <= 0 || seen[id] {
			continue
		}
		seen[id] = true
		if len(seen) > maxCloudClaimsPerRun {
			claim.Issues = append(claim.Issues, "待领记录超过单次处理上限")
			break
		}
		// 上一条领取可能已经把它一并冲掉，按最新快照再判一次。
		if !cloudRewardPending(current.Result.ReceiveList, id) {
			continue
		}

		ack, claimErr := c.postReceiveV3(ctx, id, item.CloudType, deviceID)
		if ack != nil && (ack.Code == "614" || ack.Code == "615") {
			// 上游在聚合/验证场景用 614/615 表示「只能 App 内领」。
			claim.AppRequired = true
		}
		if claimErr != nil {
			claim.Issues = append(claim.Issues, fmt.Sprintf("云朵记录 %d：%v", id, claimErr))
			// 变更请求结果不确定：不重放，继续下一条。
			continue
		}
		if !ack.hasNumbers {
			claim.Issues = append(claim.Issues, fmt.Sprintf("云朵记录 %d：领取响应缺少有效的到账数量", id))
			continue
		}

		previousTotal := current.Result.Total
		after, checkErr := c.SignInInfo(ctx)
		if checkErr != nil || !after.Success || after.Result.ReceiveList == nil {
			claim.Issues = append(claim.Issues, "领取后状态确认失败")
			break
		}
		current = after
		if cloudRewardPending(after.Result.ReceiveList, id) {
			claim.Issues = append(claim.Issues, fmt.Sprintf("云朵记录 %d：领取接口返回成功但记录仍待领取", id))
			continue
		}
		if ack.Total < previousTotal+ack.Receive || after.Result.Total < ack.Total {
			claim.Issues = append(claim.Issues, fmt.Sprintf("云朵记录 %d：领取回包与余额变化不一致，到账结果待确认", id))
			continue
		}
		claim.Received += ack.Receive
		claim.Claimed++
	}

	// 失败/歧义的领取可能与另一处领取并发，报告前按最新快照复核一次。
	if len(claim.Issues) > 0 {
		if latest, err := c.SignInInfo(ctx); err == nil && latest.Success && latest.Result.ReceiveList != nil {
			current = latest
		}
	}
	claim.Total = current.Result.Total
	claim.ToReceive = current.Result.ToReceive
	if claim.ToReceive > 0 {
		claim.Issues = append(claim.Issues, fmt.Sprintf("仍有 %d 云朵待领取", claim.ToReceive))
	} else {
		for _, item := range current.Result.ReceiveList {
			if item.CloudType == 0 && item.RewardID() > 0 {
				claim.Issues = append(claim.Issues, "复查列表仍存在可领取记录")
				break
			}
		}
	}
	return claim, nil
}

// receiveAck 是 receiveV3 的业务回包。
type receiveAck struct {
	Code       string
	Message    string
	Receive    int
	Total      int
	hasNumbers bool
}

// postReceiveV3 领取一条云朵记录。变更类请求，禁止重试。
func (c *Client) postReceiveV3(ctx context.Context, id int64, cloudType int, deviceID string) (*receiveAck, error) {
	headers := c.receiveHeaders()
	headers["isDeviceId"] = "true"
	headers["Content-Type"] = "application/json;charset=UTF-8"
	resp, err := c.PostJSON(ctx, c.ep.MobileMarket+"/signin/page/receiveV3", headers, map[string]any{
		"client":    "app",
		"cloudId":   id,
		"cloudType": cloudType,
		"deviceId":  deviceID,
	}, WithoutRetries(), WithTimeout(20*time.Second))
	if err != nil {
		return nil, fmt.Errorf("领取接口请求失败：%w", err)
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return nil, fmt.Errorf("领取接口 HTTP %d", resp.Status)
	}
	var envelope struct {
		Code    flexibleCode   `json:"code"`
		Message string         `json:"message"`
		Msg     string         `json:"msg"`
		Success bool           `json:"success"`
		Result  map[string]any `json:"result"`
	}
	if err := json.Unmarshal(resp.Body, &envelope); err != nil {
		return nil, fmt.Errorf("解析领取响应失败：%w", err)
	}
	ack := &receiveAck{Code: string(envelope.Code), Message: firstNonEmpty(envelope.Msg, envelope.Message)}
	if !flexibleSuccess(envelope.Code, envelope.Success, ack.Message) {
		return ack, fmt.Errorf("领取接口业务失败：code=%s %s",
			firstNonEmpty(string(envelope.Code), "missing"), firstNonEmpty(ack.Message, "上游未返回原因"))
	}
	amount, amountOK := intFromAny(envelope.Result["receive"])
	total, totalOK := intFromAny(envelope.Result["total"])
	if amountOK && totalOK && amount >= 0 {
		ack.Receive = amount
		ack.Total = total
		ack.hasNumbers = true
	}
	return ack, nil
}

// cloudRewardPending 判断一条记录是否仍在待领列表里。
func cloudRewardPending(items []ReceiveItem, id int64) bool {
	for _, item := range items {
		if item.CloudType == 0 && item.RewardID() == id {
			return true
		}
	}
	return false
}

// flexibleSuccess 兼容上游三种成功写法：code=0、success=true、msg=success。
func flexibleSuccess(code flexibleCode, success bool, message string) bool {
	if strings.TrimSpace(string(code)) == "0" || success {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(message), "success")
}

// intFromAny 把上游「整数/浮点/字符串/json.Number」四种写法归一成 int。
func intFromAny(value any) (int, bool) {
	switch v := value.(type) {
	case nil:
		return 0, false
	case int:
		return v, true
	case int64:
		return int(v), true
	case float64:
		return int(v), true
	case json.Number:
		n, err := v.Int64()
		return int(n), err == nil
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(v))
		return n, err == nil
	default:
		return 0, false
	}
}
