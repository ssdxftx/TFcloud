package caiyun

// 移动云盘活动接口客户端。
//
// 这一层负责三件与风控直接相关的事情：
//  1. 每个账号一套稳定的设备身份（deviceId / smid / UA / clientInfo 同源）；
//  2. 上游要求的伪装请求头（App WebView 的 x-yun-client-info、deviceId、jwtToken…）；
//  3. 与上游原实现一致的网络策略：GET 才自动重试、变更请求绝不重放、熔断保护。

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"time"

	"tfcloud/internal/sign"
)

const (
	// 签到中心（云朵中心）的 m 域网关。
	mobileMarketURL = "https://m.mcloud.139.com/ycloud"
	// 签到入口页（Referer 必须与它一致）。
	portalPageURL = "https://m.mcloud.139.com/portal/mobilecloud/index.html"
	// 访问埋点。
	journalingURL = "https://m.mcloud.139.com/ycloud/visitlog/journaling"

	defaultSourceID = "1097"
	targetSourceID  = "001005"

	defaultMaxRetries   = 3
	defaultRetryDelay   = time.Second
	maxResponseBodySize = 8 << 20

	circuitFailureThreshold = 10
	circuitOpenTimeout      = 30 * time.Second
	circuitHalfOpenRequests = 5
)

// Endpoints 汇总本包访问的上游地址。默认值就是线上地址，
// 测试可以整体替换成 httptest 服务，避免任何真实外呼。
type Endpoints struct {
	DeviceProfile string // 数美设备指纹注册
	SpecToken     string // 统一认证出票
	TyrzLogin     string // SSO 换 JWT
	ServerTime    string // 上游时钟
	AppRefresh    string // APP refreshToken
	MobileMarket  string // 签到中心 base（形如 https://host/ycloud）
	Portal        string // 签到入口页
	Journaling    string // 访问埋点
}

// DefaultEndpoints 返回线上默认地址。
func DefaultEndpoints() Endpoints {
	return Endpoints{
		DeviceProfile: defaultDeviceProfileURL,
		SpecToken:     specTokenURL,
		TyrzLogin:     tyrzLoginURL,
		ServerTime:    serverTimeURL,
		AppRefresh:    appRefreshURL,
		MobileMarket:  mobileMarketURL,
		Portal:        portalPageURL,
		Journaling:    journalingURL,
	}
}

// ErrCircuitOpen 表示上游已连续失败，本次请求被主动拦下。
var ErrCircuitOpen = errors.New("上游连续失败，熔断中")

// Response 是上游响应的最小投影。
type Response struct {
	Status int
	Body   []byte
	JSON   map[string]any
	Header http.Header
	URL    string
}

// Text 返回响应体字符串。
func (r *Response) Text() string {
	if r == nil {
		return ""
	}
	return string(r.Body)
}

type circuitBreaker struct {
	mu               sync.Mutex
	failures         int
	openUntil        time.Time
	halfOpenInFlight int
}

func (b *circuitBreaker) allow(now time.Time) error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.openUntil.IsZero() {
		return nil
	}
	if now.Before(b.openUntil) {
		return ErrCircuitOpen
	}
	if b.halfOpenInFlight >= circuitHalfOpenRequests {
		return ErrCircuitOpen
	}
	b.halfOpenInFlight++
	return nil
}

func (b *circuitBreaker) recordSuccess() {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.failures = 0
	b.openUntil = time.Time{}
	b.halfOpenInFlight = 0
}

func (b *circuitBreaker) recordFailure(now time.Time) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.openUntil.IsZero() {
		b.openUntil = now.Add(circuitOpenTimeout)
		b.halfOpenInFlight = 0
		return
	}
	b.failures++
	if b.failures >= circuitFailureThreshold {
		b.openUntil = now.Add(circuitOpenTimeout)
		b.halfOpenInFlight = 0
	}
}

// Client 是一个账号的活动接口客户端，不是并发安全的会话容器：
// 每个账号、每次执行用一个实例。
type Client struct {
	hc      *http.Client
	jar     http.CookieJar
	breaker *circuitBreaker
	ep      Endpoints

	customHTTP   bool
	allowPrivate bool
	userAgent    string
	clientInfo   string
	deviceInfo   string
	deviceID     string
	smid         string
	model        DeviceModel
	netType      string
	sourceID     string

	auth       string // Basic 之后的 base64 片段
	jwtToken   string
	ssoToken   string
	userDomain string

	maxRetries int
	retryDelay time.Duration

	// warmUp 记录签到入口预热是否已完成，避免同一实例重复埋点。
	warmUp bool
	// receiveWarmUp 记录「领取入口」埋点是否已补，与 warmUp 分开计一次。
	receiveWarmUp bool
	// warmUpEnabled 对应账号设置里的预热开关；false 时入口页与埋点全部跳过。
	warmUpEnabled bool
}

// Option 用于覆盖默认配置，测试里几乎都会用到。
type Option func(*Client)

// WithHTTPClient 替换底层 http.Client（测试注入 httptest transport）。
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc != nil {
			c.hc = hc
			c.customHTTP = true
			if hc.Jar != nil {
				c.jar = hc.Jar
			}
		}
	}
}

// WithAllowPrivateEndpoints 允许连接回环/内网地址，仅供测试注入 httptest 服务使用。
func WithAllowPrivateEndpoints() Option {
	return func(c *Client) { c.allowPrivate = true }
}

// WithDeviceIdentity 注入一套确定的设备身份。
func WithDeviceIdentity(identity DeviceIdentity) Option {
	return func(c *Client) {
		c.applyDeviceIdentity(identity)
	}
}

// WithSourceID 覆盖活动来源 ID。
func WithSourceID(sourceID string) Option {
	return func(c *Client) {
		if v := strings.TrimSpace(sourceID); v != "" {
			c.sourceID = v
		}
	}
}

// WithRetryPolicy 覆盖重试次数与退避基数（测试里通常压到毫秒级）。
func WithRetryPolicy(maxRetries int, delay time.Duration) Option {
	return func(c *Client) {
		if maxRetries < 0 {
			maxRetries = 0
		}
		c.maxRetries = maxRetries
		if delay < 0 {
			delay = 0
		}
		c.retryDelay = delay
	}
}

// WithEndpoints 整体替换上游地址（测试专用）。
func WithEndpoints(ep Endpoints) Option {
	return func(c *Client) {
		if ep.DeviceProfile != "" {
			c.ep.DeviceProfile = ep.DeviceProfile
		}
		if ep.SpecToken != "" {
			c.ep.SpecToken = ep.SpecToken
		}
		if ep.TyrzLogin != "" {
			c.ep.TyrzLogin = ep.TyrzLogin
		}
		if ep.ServerTime != "" {
			c.ep.ServerTime = ep.ServerTime
		}
		if ep.AppRefresh != "" {
			c.ep.AppRefresh = ep.AppRefresh
		}
		if ep.MobileMarket != "" {
			c.ep.MobileMarket = ep.MobileMarket
		}
		if ep.Portal != "" {
			c.ep.Portal = ep.Portal
		}
		if ep.Journaling != "" {
			c.ep.Journaling = ep.Journaling
		}
	}
}

// Endpoints 返回当前生效的上游地址。
func (c *Client) Endpoints() Endpoints { return c.ep }

// NewClient 构造默认客户端：复用 sign 包的出站安全策略（HTTPS-only 重定向、
// 拒绝内网跳转），再叠加移动云盘需要的 cookie jar 与 IPv4 优先拨号。
func NewClient(options ...Option) *Client {
	base := sign.NewHTTPFollow()
	jar, _ := cookiejar.New(nil)
	c := &Client{
		hc: &http.Client{
			Timeout:       base.Client.Timeout,
			CheckRedirect: base.Client.CheckRedirect,
			Transport:     sharedTransport(),
			Jar:           jar,
		},
		jar:        jar,
		ep:         DefaultEndpoints(),
		breaker:    &circuitBreaker{},
		netType:    "1",
		sourceID:   defaultSourceID,
		maxRetries: defaultMaxRetries,
		retryDelay: defaultRetryDelay,
		// 默认开启预热：入口页访问 + 6 条埋点是上游活动页的正常轨迹。
		warmUpEnabled: true,
	}
	for _, apply := range options {
		if apply != nil {
			apply(c)
		}
	}
	if c.allowPrivate && !c.customHTTP {
		c.hc.Transport = sharedPrivateTransport()
	}
	if c.userAgent == "" {
		c.applyDeviceIdentity(FallbackDeviceIdentity(PickDeviceModel(nil)))
	}
	return c
}

var (
	transportOnce        sync.Once
	transport            *http.Transport
	privateTransportOnce sync.Once
	privateTransport     *http.Transport
)

// sharedTransport 复用连接池，并对域名做 IPv4 优先解析，同时沿用
// sign 包的出站安全策略（拒绝内网目标与 DNS 解析后的私网地址）。
func sharedTransport() *http.Transport {
	transportOnce.Do(func() {
		clone := http.DefaultTransport.(*http.Transport).Clone()
		clone.Proxy = nil
		clone.DialContext = ipv4FirstDialer(sign.SafeDialContext)
		transport = clone
	})
	return transport
}

// sharedPrivateTransport 仅供测试：保留 IPv4 优先拨号，但不拦截回环地址。
func sharedPrivateTransport() *http.Transport {
	privateTransportOnce.Do(func() {
		clone := http.DefaultTransport.(*http.Transport).Clone()
		dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
		clone.DialContext = ipv4FirstDialer(dialer.DialContext)
		privateTransport = clone
	})
	return privateTransport
}

func ipv4FirstDialer(dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(address)
		ip := net.ParseIP(host)
		if network != "tcp" || err != nil || (ip != nil && ip.To4() == nil) {
			return dial(ctx, network, address)
		}
		conn, firstErr := dial(ctx, "tcp4", address)
		if firstErr == nil {
			return conn, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		conn, err = dial(ctx, network, address)
		if err == nil {
			return conn, nil
		}
		return nil, errors.Join(firstErr, err)
	}
}

// SetDeviceIdentity 覆盖当前设备身份（注册成功后回填真实 deviceId）。
func (c *Client) SetDeviceIdentity(identity DeviceIdentity) { c.applyDeviceIdentity(identity) }

func (c *Client) applyDeviceIdentity(identity DeviceIdentity) {
	if model := identity.Profile; model.Model != "" {
		c.model = model
		if identity.UserAgent == "" {
			identity.UserAgent = UserAgentFor(model)
		}
	}
	if identity.UserAgent != "" {
		c.userAgent = identity.UserAgent
	}
	if identity.DeviceID != "" {
		c.deviceID = NormalizeDeviceID(identity.DeviceID)
	}
	if identity.SMID != "" {
		c.smid = identity.SMID
	}
	if c.deviceID != "" {
		profile := identity.Profile
		if profile.Model == "" {
			profile = c.model
		}
		// 注册回调可能只带回 deviceId；此时沿用已选机型，避免把
		// x-yun-client-info 覆盖成空机型。
		if profile.Model != "" {
			info := ClientInfoFor(profile, c.deviceID)
			c.clientInfo = info
			c.deviceInfo = info
		}
		SeedDeviceCookies(c.jar, "https://m.mcloud.139.com/", c.deviceID, c.smid)
	}
}

// SetAuth 写入 Authorization 的 base64 片段（不含 "Basic " 前缀）。
func (c *Client) SetAuth(auth string) {
	auth = strings.TrimSpace(auth)
	if len(auth) >= 6 && strings.EqualFold(auth[:6], "Basic ") {
		auth = strings.TrimSpace(auth[6:])
	}
	c.auth = auth
	// App WebView 会把当前 Basic 载荷同时塞进 cookieTokenKey。
	cookie := &http.Cookie{Name: "cookieTokenKey", Path: "/", Secure: true, MaxAge: -1}
	if decoded, err := base64.StdEncoding.DecodeString(auth); err == nil && strings.Count(string(decoded), ":") >= 2 {
		cookie.Value = url.QueryEscape(auth)
		cookie.MaxAge = 0
	}
	if u, err := url.Parse("https://m.mcloud.139.com/"); err == nil {
		c.jar.SetCookies(u, []*http.Cookie{cookie})
	}
}

// SetJWTToken 写入 m 域 JWT，并同步 cookie。
func (c *Client) SetJWTToken(token string) {
	c.jwtToken = strings.TrimSpace(token)
	if c.jwtToken == "" {
		return
	}
	c.userDomain = userDomainIDFromJWT(c.jwtToken)
	for _, domain := range []string{"m.mcloud.139.com", "mrp.mcloud.139.com", "caiyun.feixin.10086.cn"} {
		c.SetCookie("jwtToken", c.jwtToken, domain)
	}
	c.SetCookie("sensors_stay_time", fmt.Sprintf("%d", time.Now().UnixMilli()), "m.mcloud.139.com")
	if c.userDomain != "" {
		c.SetCookie("userDomainId", c.userDomain, "m.mcloud.139.com")
	}
}

// SetSSOToken 记录当前 SSO 票据，用于拼活动入口 URL。
func (c *Client) SetSSOToken(token string) { c.ssoToken = strings.TrimSpace(token) }

// SetWarmUpEnabled 控制入口页与访问埋点是否发送（对应 caiyun_warmup 设置）。
// 关掉之后签到与领取仍然照跑，只是不再补活动页轨迹。
func (c *Client) SetWarmUpEnabled(enabled bool) { c.warmUpEnabled = enabled }

// SetCookie 手工向指定域名写一个 cookie。
func (c *Client) SetCookie(name, value, domain string) {
	u, err := url.Parse("https://" + domain)
	if err != nil {
		return
	}
	c.jar.SetCookies(u, []*http.Cookie{{Name: name, Value: value, Domain: domain, Path: "/"}})
}

// DeviceID 返回当前设备标识。
func (c *Client) DeviceID() string { return c.deviceID }

// SMID 返回当前 smid。
func (c *Client) SMID() string { return c.smid }

// UserAgent 返回当前 UA。
func (c *Client) UserAgent() string { return c.userAgent }

// Model 返回当前设备机型身份。
func (c *Client) Model() DeviceModel { return c.model }

// SourceID 返回当前活动来源 ID。
func (c *Client) SourceID() string { return c.sourceID }

// PortalURL 拼签到入口页地址，Referer 必须与入口页一致。
func (c *Client) PortalURL() string {
	return portalURL(c.ep.Portal, c.ssoToken, c.sourceID)
}

// portalURL 拼签到入口页；sourceid、token 与 targetSourceId 三段都参与上游校验。
func portalURL(base, ssoToken, sourceID string) string {
	if strings.TrimSpace(base) == "" {
		base = portalPageURL
	}
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	if strings.TrimSpace(sourceID) == "" {
		sourceID = defaultSourceID
	}
	return fmt.Sprintf("%s%spath=newsignin&sourceid=%s&enableShare=1&token=%s&targetSourceId=%s",
		base, sep, url.QueryEscape(sourceID), url.QueryEscape(ssoToken), targetSourceID)
}

// baseHeaders 构造默认请求头，等价于 App WebView 发出的那套。
func (c *Client) baseHeaders(target string, extra map[string]string) map[string]string {
	headers := map[string]string{
		"User-Agent":        c.userAgent,
		"Accept":            "application/json, text/plain, */*",
		"Content-Type":      "application/json;charset=UTF-8",
		"x-yun-client-info": c.clientInfo,
		"x-DeviceInfo":      c.deviceInfo,
		"x-NetType":         c.netType,
		"x-requested-with":  "com.chinamobile.mcloud",
		"charset":           "utf-8",
	}
	if c.deviceID != "" {
		headers["deviceId"] = c.deviceID
	}

	u, err := url.Parse(target)
	host := ""
	if err == nil {
		host = u.Hostname()
	}
	switch {
	case host == "gp.mcloud.139.com":
		if c.jwtToken != "" {
			headers["jwtToken"] = c.jwtToken
			headers["jwttoken"] = c.jwtToken
		}
	case strings.Contains(host, "mcloud.139.com"), strings.Contains(host, "caiyun.feixin.10086.cn"):
		if c.jwtToken != "" {
			headers["jwtToken"] = c.jwtToken
			headers["jwttoken"] = c.jwtToken
		}
	}
	if c.auth != "" {
		headers["Authorization"] = "Basic " + c.auth
	}

	merged := make(map[string]string, len(headers)+len(extra))
	for k, v := range headers {
		if v != "" {
			merged[http.CanonicalHeaderKey(k)] = v
		}
	}
	for k, v := range extra {
		if strings.TrimSpace(v) != "" {
			merged[http.CanonicalHeaderKey(k)] = v
		}
	}
	return merged
}

type requestOptions struct {
	withoutRetries        bool
	withoutDefaultHeaders bool
	withoutRedirects      bool
	timeout               time.Duration
}

// RequestOption 控制单次请求的重试与超时。
type RequestOption func(*requestOptions)

// WithoutRetries 用于「变更类 GET」：超时可能已经生效，重放会重复签到。
func WithoutRetries() RequestOption {
	return func(o *requestOptions) { o.withoutRetries = true }
}

// WithoutRedirects 让 3xx 原样返回给调用方，不跟随。
// 出票这类独立协议要求请求只落在配置的那个地址上（上游同样如此）。
func WithoutRedirects() RequestOption {
	return func(o *requestOptions) { o.withoutRedirects = true }
}

// WithoutDefaultHeaders 用于独立协议（例如数美设备指纹），不继承云盘凭据头。
func WithoutDefaultHeaders() RequestOption {
	return func(o *requestOptions) { o.withoutDefaultHeaders = true }
}

// WithTimeout 覆盖单次请求超时（含读响应体）。
func WithTimeout(timeout time.Duration) RequestOption {
	return func(o *requestOptions) { o.timeout = timeout }
}

// Do 发送请求并读完整响应体。
func (c *Client) Do(ctx context.Context, method, target string, headers map[string]string, body any, options ...RequestOption) (*Response, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := c.breaker.allow(time.Now()); err != nil {
		return nil, fmt.Errorf("请求被拒绝: %w", err)
	}

	opts := requestOptions{}
	for _, apply := range options {
		if apply != nil {
			apply(&opts)
		}
	}

	client := c.hc
	if opts.timeout > 0 {
		local := *c.hc
		local.Timeout = opts.timeout
		client = &local
	}
	if opts.withoutRedirects {
		local := *client
		local.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
		client = &local
	}

	var payload []byte
	switch value := body.(type) {
	case nil:
	case string:
		payload = []byte(value)
	case []byte:
		payload = value
	default:
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("序列化请求体失败: %w", err)
		}
		payload = encoded
	}

	maxRetries := 0
	if !opts.withoutRetries && retriesByDefault(method) {
		maxRetries = c.maxRetries
	}

	var lastResp *Response
	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if attempt > 0 && c.retryDelay > 0 {
			delay := retryBackoff(c.retryDelay, attempt)
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		var reader io.Reader
		if payload != nil {
			reader = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, target, reader)
		if err != nil {
			return nil, fmt.Errorf("创建请求失败: %w", err)
		}
		var all map[string]string
		if opts.withoutDefaultHeaders {
			all = make(map[string]string, len(headers))
			for k, v := range headers {
				all[http.CanonicalHeaderKey(k)] = v
			}
		} else {
			all = c.baseHeaders(target, headers)
		}
		for k, v := range all {
			req.Header.Set(k, v)
		}

		resp, err := client.Do(req)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, ctxErr
			}
			lastErr = fmt.Errorf("请求失败: %w", sanitizeTransportError(err))
			lastResp = nil
			continue
		}

		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodySize))
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = fmt.Errorf("读取响应失败: %w", readErr)
			lastResp = nil
			continue
		}

		out := &Response{
			Status: resp.StatusCode,
			Body:   raw,
			Header: resp.Header,
			URL:    target,
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
			var parsed map[string]any
			if err := json.Unmarshal(trimmed, &parsed); err == nil {
				out.JSON = parsed
			}
		}

		if resp.StatusCode >= http.StatusInternalServerError {
			lastResp = out
			lastErr = nil
			if attempt < maxRetries {
				continue
			}
			// 重试耗尽仍 5xx：计入熔断，但把响应交给调用方判断业务语义。
			c.breaker.recordFailure(time.Now())
			return out, nil
		}
		c.breaker.recordSuccess()
		return out, nil
	}

	c.breaker.recordFailure(time.Now())
	if lastResp != nil {
		return lastResp, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("请求失败: 未知错误")
}

// Get 发起 GET 请求。
func (c *Client) Get(ctx context.Context, target string, headers map[string]string, options ...RequestOption) (*Response, error) {
	return c.Do(ctx, http.MethodGet, target, headers, nil, options...)
}

// PostJSON 发起 JSON 请求体 POST。
func (c *Client) PostJSON(ctx context.Context, target string, headers map[string]string, body any, options ...RequestOption) (*Response, error) {
	return c.Do(ctx, http.MethodPost, target, headers, body, options...)
}

// PostForm 发起表单 POST。
func (c *Client) PostForm(ctx context.Context, target string, headers map[string]string, form string, options ...RequestOption) (*Response, error) {
	if headers == nil {
		headers = map[string]string{}
	}
	headers["Content-Type"] = "application/x-www-form-urlencoded;charset=UTF-8"
	return c.Do(ctx, http.MethodPost, target, headers, form, options...)
}

// RawHTTPClient 暴露底层客户端，供设备指纹注册等独立协议使用。
func (c *Client) RawHTTPClient() *http.Client { return c.hc }

func retriesByDefault(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

// retryBackoff 指数退避 + 25% 抖动，避免多账号同时重试。
func retryBackoff(base time.Duration, attempt int) time.Duration {
	if base <= 0 {
		return 0
	}
	if attempt < 1 {
		attempt = 1
	}
	shift := attempt - 1
	if shift > 6 {
		shift = 6
	}
	backoff := base * time.Duration(1<<shift)
	jitter := backoff / 4
	if jitter <= 0 {
		return backoff
	}
	return backoff + time.Duration(rand.Int63n(int64(jitter)+1))
}

// sanitizeTransportError 去掉 *url.Error 里的完整 URL，避免 sso/JWT 落进错误信息。
func sanitizeTransportError(err error) error {
	for {
		var urlErr *url.Error
		if !errors.As(err, &urlErr) || urlErr.Err == nil {
			break
		}
		err = urlErr.Err
	}
	return err
}
