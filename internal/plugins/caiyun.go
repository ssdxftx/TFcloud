package plugins

// 移动云盘（139 云盘）签到插件。
//
// 上游没有公开 API，签到链路要从 App/H5 的私有接口还原：
//
//	设备指纹注册（数美）→ 出票（querySpecToken）→ 换 JWT（tyrzLogin）
//	→ 访问埋点预热 → 读签到状态（infoV3）→ 签到（startSignIn）→ 复核
//	→ 领云朵（receiveV3）→ 任务表（taskListV3/click/receiveTask）
//
// 其中「设备指纹注册 + 埋点预热 + 一致的请求头」属于签到必需的风控配套，
// 已经随插件一起移植；抢兑链路（滑块题解、抢购调度、Chrome TLS 指纹）
// 与签到无关，未纳入本插件。
//
// 后半段（领云朵、任务表）是签到页的「入账」环节：签到只把云朵记进待领
// 列表，不领取余额不会涨。两者失败都只降级为提示，不改签到结论。

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"time"

	"tfcloud/internal/caiyun"
	"tfcloud/internal/sign"
)

const (
	caiyunDeviceTimeout = 20 * time.Second
	caiyunActionSign    = "daily_sign"
	// 领云朵 + 任务表要串行发若干请求，留足预算；签到本身另有 60s 预算。
	caiyunPostStepsTimeout = 150 * time.Second
)

// Caiyun 是移动云盘签到插件。
type Caiyun struct {
	http *sign.HTTP
	// dial 构造上游客户端，测试可注入 httptest 版本。
	dial func(credentials map[string]any) (*caiyun.Client, error)
}

// NewCaiyun 构造插件实例。
func NewCaiyun(h *sign.HTTP) *Caiyun { return &Caiyun{http: h} }

func (p *Caiyun) Metadata() sign.Metadata {
	return sign.Metadata{
		Code: "caiyun", Name: "移动云盘", Version: "0.2.0",
		Description:     "移动云盘（139 云盘）每日签到，自动注册设备指纹、按需换取登录态、领取云朵并处理可协议完成的任务",
		CredentialTypes: []string{"authorization"},
		Status:          "ready",
	}
}

func (p *Caiyun) CredentialRules() []sign.CredentialRule {
	return []sign.CredentialRule{
		{Key: "authorization", Required: true},
		{Key: "jwt_token", Required: false},
		{Key: "device_id", Required: false},
	}
}

func (p *Caiyun) SupportedActions() []string { return []string{caiyunActionSign} }

func (p *Caiyun) ValidateAccount(creds map[string]any) (*sign.Profile, error) {
	profile, _, err := p.ValidateAccountWithRefresh(creds)
	return profile, err
}

// ValidateAccountWithRefresh 校验账号并把刷新后的登录态一起交回，由上层加密落库。
func (p *Caiyun) ValidateAccountWithRefresh(creds map[string]any) (*sign.Profile, map[string]any, error) {
	session, err := p.openSession(context.Background(), creds)
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	info, err := session.signInWithJWTRecovery(ctx, func() (*caiyun.SignInState, error) {
		return session.client.SignInInfo(ctx)
	})
	if err != nil {
		return nil, nil, caiyunUpstreamError(err)
	}
	if !info.Success {
		return nil, nil, caiyunBusinessError(info.Code, info.Message, "读取签到状态失败")
	}

	masked := maskCaiyunPhone(session.phone)
	profile := &sign.Profile{
		ExternalID:  caiyunAccountID(session.phone),
		DisplayName: "移动云盘 · " + masked,
		Extra: map[string]any{
			"phone":          masked,
			"cloud_total":    info.Result.Total,
			"to_receive":     info.Result.ToReceive,
			"today_signed":   info.Result.TodaySigned(),
			"next_month":     info.Result.NextMonthGet,
			"provider":       "移动云盘",
			"device_live":    session.identity.Registered,
			"jwt_expires_at": session.jwtExpiryText(),
			// 补签入口的可用性：只读展示，插件本身不做补签动作。
			"backup_available": info.Result.BackupAvailable(),
		},
	}
	return profile, session.credentialsPatch(), nil
}

func (p *Caiyun) Execute(ctx context.Context, c *sign.Context) (*sign.Result, error) {
	if c.Action != "" && c.Action != caiyunActionSign {
		return nil, sign.Fail("PLUGIN_ACTION_NOT_SUPPORTED", "移动云盘插件只支持每日签到", 400)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	session, err := p.openSession(ctx, c.Credentials)
	if err != nil {
		return nil, err
	}
	record, err := session.dailySign(ctx, c)
	if err != nil {
		return nil, err
	}
	// 签到结论已确定，再走「入账」环节：领云朵 + 任务表。
	// 这两步失败只补提示，不翻转签到状态，避免把已经签成功的账号记成失败。
	// 任务表与签到相互独立：签到失败时仍要领取历史云朵、推进可完成任务；
	// 只有命中风控时跳过，避免在风控状态下继续打请求。
	if record.Code != "CAIYUN_RISK_CONTROL" {
		session.postSignSteps(ctx, c, &record)
	}
	c.Emit(record)

	result := &sign.Result{
		Status:  "succeeded",
		Message: record.Message,
		Records: []sign.Record{record},
		Summary: map[string]any{
			"cloud_total": record.Rewards["cloud_total"],
			"gained":      record.Rewards["cloud_gained"],
			"to_receive":  record.Rewards["to_receive"],
		},
	}
	// 入账环节的数据只在真的跑过时才有值，别往摘要里塞 nil。
	if claimed, ok := record.Rewards["cloud_claimed"]; ok {
		result.Summary["claimed"] = claimed
	}
	if tasks, ok := record.Metrics["tasks_done"]; ok {
		result.Summary["tasks_done"] = tasks
	}
	if claimed, ok := record.Metrics["tasks_claimed"]; ok {
		result.Summary["tasks_claimed"] = claimed
	}
	if record.Status == "failed" {
		result.Status = "failed"
	} else {
		// 只有确认签到成功才更新资料，避免失败时把「今天已签」写脏。
		result.ProfilePatch = map[string]any{
			"phone":        maskCaiyunPhone(session.phone),
			"cloud_total":  record.Rewards["cloud_total"],
			"today_signed": true,
		}
	}
	if patch := session.credentialsPatch(); len(patch) > 0 {
		result.Credentials = patch
	}
	return result, nil
}

// ---------- 会话 ----------

type caiyunSession struct {
	creds    map[string]any
	auth     *caiyun.Credentials
	client   *caiyun.Client
	identity caiyun.DeviceIdentity
	phone    string
	changed  bool

	jwtExpiry time.Time
	// refreshTried 防止同一会话对 authorization 续期重复发起请求。
	refreshTried bool
	// deviceWarning 记录设备指纹注册失败的原因：签到照跑，但要在结果里说明。
	deviceWarning string
}

// caiyunAuthorizationRefreshLead 与上游一致：到期前 72 小时主动轮换，
// 硬过期后 refreshToken 会被拒绝，只能重新授权。
const caiyunAuthorizationRefreshLead = 72 * time.Hour

func caiyunAuthorizationNeedsRefresh(expireAt int64, now time.Time) bool {
	if expireAt <= 0 {
		return false
	}
	return expireAt <= now.Add(caiyunAuthorizationRefreshLead).UnixMilli()
}

type caiyunCachedAuthorization struct {
	Authorization string
	ExpireAt      int64
}

var caiyunAuthorizationCache sync.Map
var caiyunRefreshLocks sync.Map

func caiyunRefreshLock(phone string) *sync.Mutex {
	value, _ := caiyunRefreshLocks.LoadOrStore(phone, &sync.Mutex{})
	return value.(*sync.Mutex)
}

func caiyunLatestAuthorization(phone string, current *caiyun.Credentials) *caiyun.Credentials {
	value, ok := caiyunAuthorizationCache.Load(phone)
	if !ok {
		return current
	}
	entry, ok := value.(caiyunCachedAuthorization)
	if !ok || entry.ExpireAt <= current.ExpireAt {
		return current
	}
	parsed, err := caiyun.ParseAuthorization(entry.Authorization)
	if err != nil {
		return current
	}
	return parsed
}

// openSession 完成「凭据解析 + 设备指纹 + 登录态」三件事。
func (p *Caiyun) openSession(ctx context.Context, creds map[string]any) (*caiyunSession, error) {
	cloned := make(map[string]any, len(creds))
	for k, v := range creds {
		cloned[k] = v
	}
	auth, err := caiyun.ParseAuthorization(sign.ValueString(cloned["authorization"]))
	if err != nil {
		return nil, sign.Fail("PLUGIN_CREDENTIAL_INVALID", "authorization 无效："+err.Error(), 422)
	}
	auth = caiyunLatestAuthorization(auth.Phone, auth)
	cloned["authorization"] = auth.Authorization

	client, err := p.newClient(cloned)
	if err != nil {
		return nil, err
	}
	client.SetAuth(auth.AuthBase64)

	session := &caiyunSession{creds: cloned, auth: auth, client: client, phone: auth.Phone}
	if err := session.bootstrapDevice(ctx); err != nil {
		return nil, err
	}
	if caiyunAuthorizationNeedsRefresh(session.auth.ExpireAt, time.Now()) {
		// 提前续期不阻塞本次执行：刷新失败时仍按原凭据尝试。
		session.tryRefreshAuthorization(ctx)
	}
	if err := session.bootstrapLogin(ctx); err != nil {
		return nil, err
	}
	return session, nil
}

func (p *Caiyun) newClient(creds map[string]any) (*caiyun.Client, error) {
	if p.dial != nil {
		return p.dial(creds)
	}
	model := caiyun.PickDeviceModel(nil)
	identity := caiyun.FallbackDeviceIdentity(model)
	if userAgent := strings.TrimSpace(sign.ValueString(creds["user_agent"])); userAgent != "" {
		identity.UserAgent = userAgent
	}
	if deviceID := strings.TrimSpace(sign.ValueString(creds["device_id"])); deviceID != "" {
		identity.DeviceID = caiyun.NormalizeDeviceID(deviceID)
		identity.SMID = strings.TrimSpace(sign.ValueString(creds["smid"]))
		identity.Registered = true
		if raw, ok := creds["device_registered"]; ok {
			identity.Registered = sign.ValueBool(raw)
		}
	}
	return caiyun.NewClient(caiyun.WithDeviceIdentity(identity)), nil
}

// bootstrapDevice 注册数美设备指纹并播种 cookie。
func (s *caiyunSession) bootstrapDevice(ctx context.Context) error {
	if strings.TrimSpace(sign.ValueString(s.creds["device_id"])) != "" {
		// 用户自带或上一次真实注册成功的 deviceId 可信；降级 ID 标记为
		// device_registered=false，下次运行仍会尝试重新注册。
		registered := true
		if raw, ok := s.creds["device_registered"]; ok {
			registered = sign.ValueBool(raw)
		}
		if registered {
			s.identity = caiyun.DeviceIdentity{
				DeviceID:   s.client.DeviceID(),
				SMID:       s.client.SMID(),
				UserAgent:  s.client.UserAgent(),
				Registered: true,
			}
			return nil
		}
	}
	registerCtx, cancel := context.WithTimeout(ctx, caiyunDeviceTimeout)
	defer cancel()
	identity, err := caiyun.RegisterDevice(
		registerCtx,
		s.client.RawHTTPClient(),
		s.client.Endpoints().DeviceProfile,
		s.client.UserAgent(),
		s.client.Model(),
	)
	if err != nil {
		// 注册失败不阻塞签到：仍然带上本地 deviceId 发请求，并在结果里提示。
		// 这个降级 ID 必须回写，否则每次运行都会换设备身份，风控一致性更差。
		s.deviceWarning = err.Error()
		s.identity = caiyun.DeviceIdentity{DeviceID: s.client.DeviceID(), UserAgent: s.client.UserAgent()}
		if identity := strings.TrimSpace(s.client.DeviceID()); identity != "" {
			s.creds["device_id"] = identity
		}
		if smid := strings.TrimSpace(s.client.SMID()); smid != "" {
			s.creds["smid"] = smid
		}
		s.creds["device_registered"] = false
		s.changed = true
		return nil
	}
	s.identity = identity
	s.client.SetDeviceIdentity(identity)
	s.creds["device_id"] = identity.DeviceID
	if identity.SMID != "" {
		s.creds["smid"] = identity.SMID
	}
	s.creds["device_registered"] = true
	s.changed = true
	return nil
}

// forceLogin 丢掉缓存 JWT 后重新换取，用于上游明确返回 90001 的场景。
func (s *caiyunSession) forceLogin(ctx context.Context) error {
	delete(s.creds, "jwt_token")
	delete(s.creds, "jwt_token_expires_at")
	s.jwtExpiry = time.Time{}
	return s.bootstrapLogin(ctx)
}

// signInWithJWTRecovery 先按缓存 JWT 请求；只有上游明确回 90001 才重登一次。
func (s *caiyunSession) signInWithJWTRecovery(ctx context.Context, fn func() (*caiyun.SignInState, error)) (*caiyun.SignInState, error) {
	state, err := fn()
	if err != nil || state == nil || state.Code != "90001" {
		return state, err
	}
	if reloginErr := s.forceLogin(ctx); reloginErr != nil {
		return state, err
	}
	return fn()
}

// bootstrapLogin 复用/换取 JWT。
func (s *caiyunSession) bootstrapLogin(ctx context.Context) error {
	if token := strings.TrimSpace(sign.ValueString(s.creds["jwt_token"])); token != "" {
		if expiry, ok := caiyun.JWTExpiry(token); !ok || expiry.After(time.Now().Add(2*time.Minute)) {
			s.client.SetJWTToken(token)
			s.jwtExpiry = expiry
			return nil
		}
	}

	loginCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	result, err := s.client.Login(loginCtx, s.auth.Authorization, s.phone)
	if err != nil {
		if errors.Is(err, caiyun.ErrTicketTargetUnavailable) {
			// 通道不可用不是凭据问题：不能把账号标成「需要重新登录」。
			return sign.Fail("CAIYUN_CHANNEL_UNAVAILABLE", "移动云盘出票通道暂不可用，请稍后重试（无需重新获取 authorization）", 503)
		}
		if errors.Is(err, caiyun.ErrCredentialExpired) {
			refreshed := false
			if !s.refreshTried {
				refreshed = s.tryRefreshAuthorization(ctx)
			}
			if refreshed {
				result, err = s.client.Login(loginCtx, s.auth.Authorization, s.phone)
				if err == nil {
					s.rememberLogin(result)
					return nil
				}
				if ctxErr := ctx.Err(); ctxErr != nil {
					return ctxErr
				}
				if errors.Is(err, caiyun.ErrTicketTargetUnavailable) {
					return sign.Fail("CAIYUN_CHANNEL_UNAVAILABLE", "移动云盘出票通道暂不可用，请稍后重试（无需重新获取 authorization）", 503)
				}
				if !errors.Is(err, caiyun.ErrCredentialExpired) {
					return sign.Fail("UPSTREAM_REQUEST_FAILED", "换取移动云盘登录态失败："+err.Error(), 502)
				}
			}
			return sign.Fail("PLUGIN_CREDENTIAL_EXPIRED", "移动云盘登录态已失效，请重新获取 authorization", 422)
		}
		return sign.Fail("UPSTREAM_REQUEST_FAILED", "换取移动云盘登录态失败："+err.Error(), 502)
	}
	s.rememberLogin(result)
	return nil
}

func (s *caiyunSession) rememberLogin(result *caiyun.AuthorizationResult) {
	if result == nil {
		return
	}
	s.jwtExpiry = result.ExpiresAt
	s.creds["jwt_token"] = result.JWTToken
	if !result.ExpiresAt.IsZero() {
		s.creds["jwt_token_expires_at"] = result.ExpiresAt.Unix()
	}
	s.changed = true
}

// tryRefreshAuthorization 走 APP refreshToken 通道换新的 authorization。
func (s *caiyunSession) tryRefreshAuthorization(ctx context.Context) bool {
	if s.refreshTried {
		return false
	}
	s.refreshTried = true
	lock := caiyunRefreshLock(s.phone)
	lock.Lock()
	defer lock.Unlock()
	if latest := caiyunLatestAuthorization(s.phone, s.auth); latest != s.auth {
		s.auth = latest
		s.client.SetAuth(latest.AuthBase64)
		s.creds["authorization"] = latest.Authorization
		delete(s.creds, "jwt_token")
		delete(s.creds, "jwt_token_expires_at")
		s.changed = true
		return true
	}
	refreshCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	// x-yun-uni 是上游识别租户的头；从既存 JWT 里取，取不到就留空（旧行为）。
	domain := caiyun.UserDomainIDFromJWT(sign.ValueString(s.creds["jwt_token"]))
	refreshed, err := s.client.RefreshAuthorization(refreshCtx, s.auth.Authorization, s.phone, domain)
	if err != nil || refreshed == nil || strings.TrimSpace(refreshed.Authorization) == "" {
		return false
	}
	parsed, err := caiyun.ParseAuthorization(refreshed.Authorization)
	if err != nil {
		return false
	}
	s.auth = parsed
	s.client.SetAuth(parsed.AuthBase64)
	s.creds["authorization"] = parsed.Authorization
	caiyunAuthorizationCache.Store(s.phone, caiyunCachedAuthorization{Authorization: parsed.Authorization, ExpireAt: parsed.ExpireAt})
	// 凭据已替换，旧 JWT 不能跨凭据继续使用；交给 bootstrapLogin 重新换票。
	delete(s.creds, "jwt_token")
	delete(s.creds, "jwt_token_expires_at")
	s.jwtExpiry = time.Time{}
	s.changed = true
	return true
}

func (s *caiyunSession) jwtExpiryText() string {
	if s.jwtExpiry.IsZero() {
		return ""
	}
	return s.jwtExpiry.Format(time.RFC3339)
}

// credentialsPatch 返回需要回写的凭据字段（只含白名单键）。
func (s *caiyunSession) credentialsPatch() map[string]any {
	if !s.changed {
		return nil
	}
	patch := map[string]any{}
	for _, key := range []string{"authorization", "jwt_token", "jwt_token_expires_at", "device_id", "smid", "device_registered"} {
		if value, ok := s.creds[key]; ok {
			if text := sign.ValueString(value); text != "" {
				patch[key] = value
			}
		}
	}
	if len(patch) == 0 {
		return nil
	}
	return patch
}

// ---------- 签到 ----------

func (s *caiyunSession) dailySign(ctx context.Context, c *sign.Context) (sign.Record, error) {
	record := sign.Record{
		Key:        "caiyun:daily_sign:" + dateTodayCST(),
		Action:     caiyunActionSign,
		TargetType: "cloud_storage",
		TargetID:   caiyunAccountID(s.phone),
		TargetName: "移动云盘 · " + maskCaiyunPhone(s.phone),
	}

	warmUp := true
	delay := 1000
	if c != nil {
		warmUp = c.BoolSetting("caiyun_warmup", true)
		delay = c.IntSetting("caiyun_delay_ms", 1000)
	}
	if delay < 0 {
		delay = 0
	}
	if delay > 5000 {
		delay = 5000
	}
	// 预热开关交给 client 统一判断：关掉时领取前的埋点也一并跳过。
	s.client.SetWarmUpEnabled(warmUp)
	if err := s.client.WarmUp(ctx); err != nil {
		// 埋点失败只影响风控观感，不影响签到结论。
		s.deviceWarning = strings.TrimSpace(s.deviceWarning + " " + err.Error())
	}

	before, err := s.signInWithJWTRecovery(ctx, func() (*caiyun.SignInState, error) {
		return s.client.SignInInfo(ctx)
	})
	if err != nil {
		return record, caiyunUpstreamError(err)
	}
	if !before.Success {
		record.Status = "failed"
		record.Code = before.Code
		record.Message = "读取签到状态失败：" + firstText(before.Message, "上游未返回原因")
		if caiyunLooksLikeRiskControl(before.Message, before.Code) {
			record.Code = "CAIYUN_RISK_CONTROL"
			record.Message = "移动云盘触发了风控校验，请先在手机 App 内完成一次签到或验证后重试"
		}
		return record, nil
	}
	if before.Result.TodaySigned() {
		record.Status = "already_done"
		record.Code = "0"
		record.Message = "移动云盘今日已签到"
		record.Rewards = map[string]any{
			"cloud_total":  before.Result.Total,
			"cloud_gained": 0,
			"to_receive":   before.Result.ToReceive,
		}
		if warning := strings.TrimSpace(s.deviceWarning); warning != "" {
			record.Message += "（设备指纹注册降级）"
		}
		return record, nil
	}

	if delay > 0 {
		if err := sleepWithContext(ctx, time.Duration(delay)*time.Millisecond); err != nil {
			return record, err
		}
	}

	start, err := s.client.StartSignIn(ctx)
	if err != nil || !start.Success {
		// 变更类 GET 的超时无法区分「没发出去」与「已生效」：必须回读状态。
		if latest, latestErr := s.client.SignInInfo(ctx); latestErr == nil && latest.Success && latest.Result.TodaySigned() {
			record.Status = "succeeded"
			record.Code = "0"
			record.Message = "签到结果待确认，回读确认今日已签到"
			record.Rewards = map[string]any{
				"cloud_total":  latest.Result.Total,
				"cloud_gained": latest.Result.SignInPoints,
				"to_receive":   latest.Result.ToReceive,
			}
			return record, nil
		}
		if err != nil {
			return record, caiyunUpstreamError(err)
		}
		record.Status = "failed"
		record.Code = start.Code
		record.Message = "签到失败：" + firstText(start.Message, "上游未返回原因")
		if caiyunLooksLikeRiskControl(start.Message, start.Code) {
			record.Code = "CAIYUN_RISK_CONTROL"
			record.Message = "移动云盘触发了风控校验，请先在手机 App 内完成一次签到或验证后重试"
		}
		return record, nil
	}

	after, afterErr := s.client.SignInInfo(ctx)
	// startSignIn 回 code=0 只代表请求被受理；上游自己的成功判据是 infoV3
	// 的 todaySignIn（或日历当天标记）确实置位，否则一律按失败处理。
	confirmed := start.Result.TodaySigned()
	if !confirmed && afterErr == nil && after.Success && after.Result.TodaySigned() {
		confirmed = true
	}
	if !confirmed {
		record.Status = "failed"
		record.Code = start.Code
		record.Message = "签到未生效：" + firstText(start.Message, "上游返回成功但今日仍未签到")
		if afterErr != nil {
			record.Message += "（回读签到状态失败：" + afterErr.Error() + "）"
		}
		if caiyunLooksLikeRiskControl(start.Message, start.Code) {
			record.Code = "CAIYUN_RISK_CONTROL"
			record.Message = "移动云盘触发了风控校验，请先在手机 App 内完成一次签到或验证后重试"
		}
		return record, nil
	}

	total := start.Result.Total
	gained := start.Result.SignInPoints
	toReceive := start.Result.ToReceive
	if afterErr == nil && after.Success {
		total = after.Result.Total
		toReceive = after.Result.ToReceive
		if delta := after.Result.Total - before.Result.Total; delta > gained {
			gained = delta
		}
	}
	if gained < 0 {
		gained = 0
	}

	record.Status = "succeeded"
	record.Code = "0"
	record.Rewards = map[string]any{
		"cloud_total":  total,
		"cloud_gained": gained,
		"to_receive":   toReceive,
	}
	parts := []string{"移动云盘签到成功"}
	if gained > 0 {
		parts = append(parts, "获得 "+itoa(gained)+" 云朵")
	}
	parts = append(parts, "当前共 "+itoa(total)+" 云朵")
	if toReceive > 0 {
		parts = append(parts, "待领取 "+itoa(toReceive))
	}
	if warning := strings.TrimSpace(s.deviceWarning); warning != "" {
		parts = append(parts, "设备指纹注册降级")
	}
	record.Message = strings.Join(parts, " · ")
	return record, nil
}

// ---------- 入账（领云朵 + 任务表） ----------

// postSignSteps 是签到之后的「入账」环节。
//
// 签到自己只把云朵记进签到页的待领列表，真正涨余额要再调 receiveV3；
// 任务表则是签到页上另一批能纯协议拿到的云朵。两者都可以用设置关掉。
//
// 纪律：签到结论已经确定，这一段任何失败都只追加提示与指标，
// 绝不改写 record.Status —— 否则「签到成功但领云朵失败」会被记成漏签。
func (s *caiyunSession) postSignSteps(ctx context.Context, c *sign.Context, record *sign.Record) {
	claim, tasks := true, true
	if c != nil {
		claim = c.BoolSetting("caiyun_claim", true)
		tasks = c.BoolSetting("caiyun_tasks", true)
	}
	if !claim && !tasks {
		return
	}
	stepCtx, cancel := context.WithTimeout(ctx, caiyunPostStepsTimeout)
	defer cancel()

	notes := make([]string, 0, 4)
	metrics := map[string]any{}

	// claimOnce 领一次云朵，并把回读到的余额写回记录。
	// 第二轮通常没有待领记录，此时不覆盖已有数字、也不追加提示。
	claimOnce := func() {
		if !s.identity.Registered {
			// 领取接口要求真实设备标识；注册失败时继续领取只会被上游判定异常。
			notes = append(notes, "设备指纹未注册，跳过云朵领取")
			metrics["claim_skipped"] = "device_unregistered"
			return
		}
		outcome, err := s.client.ClaimCloud(stepCtx)
		switch {
		case err != nil:
			notes = append(notes, "云朵领取未完成")
			metrics["claim_error"] = err.Error()
		case outcome != nil:
			if record.Rewards == nil {
				record.Rewards = map[string]any{}
			}
			// 无论有没有到账，都用领取接口回读到的余额覆盖签到时的快照。
			record.Rewards["cloud_total"] = outcome.Total
			record.Rewards["to_receive"] = outcome.ToReceive
			if outcome.Received > 0 {
				record.Rewards["cloud_claimed"] = outcome.Received
			}
			if outcome.Claimed > 0 {
				metrics["claim_count"] = outcome.Claimed
			}
			if outcome.AppRequired {
				metrics["claim_app_required"] = true
			}
			if len(outcome.Issues) > 0 {
				metrics["claim_issues"] = outcome.Issues
			}
			if note := outcome.Summary(); note != "" {
				notes = append(notes, note)
			}
		}
	}

	// 先领签到本身产生的云朵（上游第一次 receiveCompletedTaskRewards）。
	if claim {
		claimOnce()
	}

	if tasks {
		// 任务奖励（receiveTask）属于任务表本身；云朵领取由 caiyun_claim 单独控制。
		run, err := s.client.RunTaskTable(stepCtx, caiyun.TaskOptions{Claim: true, Act: true})
		switch {
		case err != nil:
			notes = append(notes, "任务表未完成")
			metrics["tasks_error"] = err.Error()
		case run != nil:
			if len(run.Done) > 0 {
				metrics["tasks_done"] = run.Done
			}
			if run.Claimed > 0 {
				metrics["tasks_claimed"] = run.Claimed
			}
			if len(run.Pending) > 0 {
				metrics["tasks_pending"] = run.Pending
			}
			if run.Skipped > 0 {
				metrics["tasks_skipped"] = run.Skipped
			}
			if len(run.Issues) > 0 {
				metrics["task_issues"] = run.Issues
			}
			if note := run.Summary(); note != "" {
				notes = append(notes, note)
			}
		}
		// 任务表刚点完成的任务会把云朵放进待领列表，再收一次才当天入账。
		if claim {
			claimOnce()
		}
	}

	if len(metrics) > 0 {
		if record.Metrics == nil {
			record.Metrics = map[string]any{}
		}
		for k, v := range metrics {
			record.Metrics[k] = v
		}
	}
	if len(notes) > 0 {
		record.Message += " · " + strings.Join(notes, " · ")
	}
}

// ---------- 错误与工具 ----------

func caiyunUpstreamError(err error) error {
	if err == nil {
		return nil
	}
	return sign.Fail("UPSTREAM_REQUEST_FAILED", "访问移动云盘失败："+err.Error(), 502)
}

func caiyunBusinessError(code, message, prefix string) error {
	message = strings.TrimSpace(message)
	if message == "" {
		message = "上游未返回原因"
	}
	if caiyunLooksLikeRiskControl(message, code) {
		return sign.Fail("CAIYUN_RISK_CONTROL", "移动云盘要求补充验证，请先在手机 App 内完成一次签到或验证", 409)
	}
	switch code {
	case "05050006", "1010010015":
		return sign.Fail("PLUGIN_CREDENTIAL_EXPIRED", "移动云盘登录态已失效，请重新获取 authorization", 422)
	}
	return sign.Fail("CAIYUN_UPSTREAM_REJECTED", prefix+"："+message+"（code="+firstText(code, "missing")+"）", 502)
}

// caiyunLooksLikeRiskControl 识别风控/人机校验类响应，单独给出可操作提示。
func caiyunLooksLikeRiskControl(message, code string) bool {
	text := strings.ToLower(strings.TrimSpace(message))
	for _, keyword := range []string{"风控", "风险", "验证", "校验", "captcha", "滑块", "deviceprofile", "设备异常", "环境异常"} {
		if strings.Contains(text, strings.ToLower(keyword)) {
			return true
		}
	}
	// 614/615 是上游在领取/签到类接口上回「需 App 内验证」的已知码；
	// 2001/2002 是历史启发式判断，没有上游码表依据，保留但不再扩展。
	switch strings.TrimSpace(code) {
	case "614", "615", "2001", "2002":
		return true
	}
	return false
}

// caiyunAccountID 用手机号派生稳定的外部账号 ID，不落明文号码。
func caiyunAccountID(phone string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(phone))))
	return hex.EncodeToString(sum[:])[:24]
}

// maskCaiyunPhone 输出 138****8000 形式，用于展示。
func maskCaiyunPhone(phone string) string {
	trimmed := strings.TrimSpace(phone)
	if len(trimmed) != 11 {
		if trimmed == "" {
			return "移动云盘账号"
		}
		if len(trimmed) > 4 {
			return trimmed[:2] + "***" + trimmed[len(trimmed)-2:]
		}
		return "移动云盘账号"
	}
	return trimmed[:3] + "****" + trimmed[7:]
}

func sleepWithContext(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
