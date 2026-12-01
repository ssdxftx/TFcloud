package caiyun

// 登录态与鉴权（上游把「换票」拆成了三段独立协议）。
//
// 移动云盘的账号凭据是一个 Basic 头：base64(platform:phone:token)。
// 想拿到活动接口要的 JWT，需要：
//
//	authorization ──querySpecToken──> 一次性 SSO 票据 ──tyrzLogin──> m 域 JWT
//
// 旧版 authorization 会过期，APP 侧还有一条 AES 加密的 refreshToken 通道，
// 可以在 expiration 前换出新的 authorization —— 这里实现它的最小可用子集。
//
// 抢兑用的滑块题解（core/slider）不属于签到链路，未移植。

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	specTokenURL  = "https://orches.yun.139.com/orchestration/auth-rebuild/token/v1.0/querySpecToken"
	tyrzLoginURL  = "https://m.mcloud.139.com/ycloud/auth-service/auth/tyrzLogin"
	serverTimeURL = "https://m.mcloud.139.com/ycloud/api/timestamp"
	appRefreshURL = "https://user-njs.yun.139.com/user/auth/refreshToken"

	// 上游 APP 协议里的固定密钥/标识（随客户端下发，不是项目自有密钥）。
	defaultAppRefreshKey = "2olBaQGYnEKoStYomsd1n7ax"
	appRefreshDeviceID   = "1E58F2CE422EB2234BB8795E316BD44B"
	h5SignatureSalt      = "sekaMdYYLIZfbCfm"

	authWebViewUA = "Mozilla/5.0 (Linux; Android 13; 23049RAD8C Build/TKQ1.221114.001; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/108.0.5359.128 Mobile Safari/537.36 MCloudApp/13.2.5 AppLanguage/zh-CN"
	authOkHTTPUA  = "okhttp/4.12.0"
)

// ErrCredentialExpired 表示上游明确判定凭据失效（需要用户重新登录）。
var ErrCredentialExpired = errors.New("云盘凭据已失效，请重新登录")

// ErrTicketTargetUnavailable 表示出票服务本身没有可用通道（票据未出、
// 或 code=1010000500）。它与「凭据失效」是两件事：重试不会有不同结果，
// 也不应把账号标成需要重新登录。
var ErrTicketTargetUnavailable = errors.New("出票通道暂不可用")

// Credentials 是解析后的 authorization。
type Credentials struct {
	Authorization string // 完整 "Basic xxx"
	AuthBase64    string // 只有 base64 片段
	Platform      string
	Phone         string
	Token         string
	ExpireAt      int64
}

// ParseAuthorization 兼容两种常见写法：
//
//	Basic base64(platform:phone:token)
//	Basic base64(platform|phone|token|expire|...)
//
// 两者都是青龙/抓包工具直接导出的形式。
func ParseAuthorization(raw string) (*Credentials, error) {
	value := strings.TrimSpace(raw)
	value = strings.Trim(value, `"`)
	if len(value) >= 6 && strings.EqualFold(value[:6], "Basic ") {
		value = strings.TrimSpace(value[6:])
	}
	if value == "" {
		return nil, fmt.Errorf("authorization 为空")
	}
	decoded, err := decodeBase64(value)
	if err != nil {
		return nil, fmt.Errorf("authorization 不是合法的 base64")
	}
	plain := string(decoded)

	platform, phone, token := "", "", ""
	if parts := strings.SplitN(plain, ":", 3); len(parts) == 3 {
		platform, phone, token = parts[0], parts[1], parts[2]
	} else if parts := strings.Split(plain, "|"); len(parts) >= 3 {
		platform, phone = parts[0], parts[1]
		token = strings.Join(parts[2:], "|")
	} else {
		return nil, fmt.Errorf("authorization 格式应为 base64(platform:phone:token)")
	}
	platform = strings.TrimSpace(platform)
	phone = strings.TrimSpace(phone)
	token = strings.TrimSpace(token)
	if phone == "" {
		return nil, fmt.Errorf("authorization 中缺少手机号")
	}
	if token == "" {
		return nil, fmt.Errorf("authorization 中缺少 token")
	}
	if platform == "" {
		platform = "mobile"
	}

	expire := time.Now().Add(30 * 24 * time.Hour).UnixMilli()
	// token 里如果带过期时间，取出来用于「是否需要先刷新」的判断。
	if fields := strings.Split(token, "|"); len(fields) > 3 {
		if ts, err := strconv.ParseInt(strings.TrimSpace(fields[3]), 10, 64); err == nil && ts > 0 {
			if ts < 1e12 {
				expire = ts * 1000
			} else {
				expire = ts
			}
		}
	}

	return &Credentials{
		Authorization: "Basic " + value,
		AuthBase64:    value,
		Platform:      platform,
		Phone:         phone,
		Token:         token,
		ExpireAt:      expire,
	}, nil
}

func decodeBase64(value string) ([]byte, error) {
	if decoded, err := base64.StdEncoding.DecodeString(value); err == nil {
		return decoded, nil
	}
	return base64.RawStdEncoding.DecodeString(value)
}

// AuthorizationResult 是一次完整换票的结果。
type AuthorizationResult struct {
	JWTToken   string
	SSOToken   string
	UserDomain string
	ExpiresAt  time.Time
}

// Login 用 authorization 换 m 域 JWT。
func (c *Client) Login(ctx context.Context, authorization, phone string) (*AuthorizationResult, error) {
	authorization = ensureBasicAuth(authorization)
	if authorization == "" {
		return nil, fmt.Errorf("authorization 为空")
	}
	if strings.TrimSpace(phone) == "" {
		return nil, fmt.Errorf("手机号为空")
	}
	var lastErr error
	// SSO 票据单次消费：重试必须重新出票，不能重放上一次的票。
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			if err := sleepContext(ctx, 600*time.Millisecond); err != nil {
				return nil, err
			}
		}
		sso, err := c.QuerySpecToken(ctx, authorization, phone, targetSourceID)
		if err != nil {
			if errors.Is(err, ErrCredentialExpired) || errors.Is(err, ErrTicketTargetUnavailable) {
				// 凭据失效与通道不可用都不是「再试一次就好」：直接上抛。
				return nil, err
			}
			lastErr = fmt.Errorf("获取 SSO 票据失败: %w", err)
			continue
		}
		jwt, err := c.TyrzLogin(ctx, sso)
		if err == nil && jwt != "" {
			c.SetSSOToken(sso)
			c.SetJWTToken(jwt)
			expiry, _ := JWTExpiry(jwt)
			return &AuthorizationResult{
				JWTToken:   jwt,
				SSOToken:   sso,
				UserDomain: userDomainIDFromJWT(jwt),
				ExpiresAt:  expiry,
			}, nil
		}
		if err != nil {
			lastErr = fmt.Errorf("换取 JWT 失败: %w", err)
			if errors.Is(err, ErrCredentialExpired) {
				return nil, err
			}
			continue
		}
		lastErr = fmt.Errorf("换取 JWT 失败: 上游未返回 token")
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("换取 JWT 失败")
	}
	return nil, lastErr
}

type specTokenResp struct {
	Success bool         `json:"success"`
	Code    flexibleCode `json:"code"`
	Message string       `json:"message"`
	Data    struct {
		Token  string `json:"token"`
		Result struct {
			Code        flexibleCode `json:"resultCode"`
			Description string       `json:"resultDesc"`
		} `json:"result"`
	} `json:"data"`
}

// flexibleCode 兼容上游「字符串或整数」两种状态码写法。
type flexibleCode string

func (c *flexibleCode) UnmarshalJSON(raw []byte) error {
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		*c = flexibleCode(strings.TrimSpace(text))
		return nil
	}
	var number int64
	if err := json.Unmarshal(raw, &number); err != nil {
		return errors.New("状态码既不是字符串也不是整数")
	}
	*c = flexibleCode(strconv.FormatInt(number, 10))
	return nil
}

func (c flexibleCode) failed() bool { return strings.Trim(string(c), "0") != "" }

// QuerySpecToken 向统一认证出票。
func (c *Client) QuerySpecToken(ctx context.Context, authorization, phone, sourceID string) (string, error) {
	if strings.TrimSpace(phone) == "" {
		return "", fmt.Errorf("手机号为空")
	}
	if strings.TrimSpace(sourceID) == "" {
		sourceID = targetSourceID
	}
	body := map[string]any{"account": phone, "toSourceId": sourceID}
	headers := map[string]string{
		"Content-Type":  "application/json",
		"User-Agent":    authWebViewUA,
		"Accept":        "*/*",
		"Host":          "orches.yun.139.com",
		"Authorization": ensureBasicAuth(authorization),
	}

	var lastErr error
	for attempt := 1; attempt <= 3; attempt++ {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		resp, err := c.Do(ctx, "POST", c.ep.SpecToken, headers, body, WithoutRetries(), WithoutRedirects(), WithTimeout(20*time.Second))
		if err != nil {
			lastErr = err
		} else if resp.Status >= 300 && resp.Status < 400 {
			return "", fmt.Errorf("出票服务返回重定向 HTTP %d", resp.Status)
		} else if resp.Status < 200 || resp.Status >= 300 {
			lastErr = fmt.Errorf("出票服务 HTTP %d", resp.Status)
		} else {
			var result specTokenResp
			if err := json.Unmarshal(resp.Body, &result); err != nil {
				lastErr = fmt.Errorf("解析出票响应失败: %w", err)
			} else if ticket, err := result.issue(sourceID); err == nil ||
				errors.Is(err, ErrCredentialExpired) || errors.Is(err, ErrTicketTargetUnavailable) {
				// 通道不可用属于「本次一定失败」，继续重试只是多打两次上游。
				return ticket, err
			} else {
				lastErr = err
			}
		}
		if attempt < 3 {
			if err := sleepContext(ctx, time.Duration(500*attempt)*time.Millisecond); err != nil {
				return "", err
			}
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("出票失败")
	}
	return "", lastErr
}

func (r *specTokenResp) issue(sourceID string) (string, error) {
	if r.Code == "05050006" || r.Code == "1010010015" || r.Code == "4006" {
		return "", fmt.Errorf("%w（code=%s）", ErrCredentialExpired, r.Code)
	}
	inner := r.Data.Result
	// 目标通道不可用：resultCode=05010048（票据未出），或 code=1010000500。
	// 判据与上游 SpecTokenError.TargetUnavailable() 一致。
	if r.Code == "1010000500" || (inner.Code == "05010048" && (r.Code == "1010199999" || !r.Code.failed())) {
		return "", fmt.Errorf("%w（code=%s/%s）", ErrTicketTargetUnavailable, r.Code, inner.Code)
	}
	if !r.Success || r.Code.failed() || inner.Code.failed() {
		if r.Code == "" && inner.Code == "" && r.Message == "" && inner.Description == "" {
			return "", fmt.Errorf("出票响应未确认成功且缺少状态码")
		}
		message := strings.TrimSpace(inner.Description)
		if message == "" {
			message = strings.TrimSpace(r.Message)
		}
		code := string(r.Code)
		if inner.Code != "" {
			code += "/" + string(inner.Code)
		}
		return "", fmt.Errorf("统一认证出票失败（%s）：%s", code, message)
	}
	ticket := strings.TrimSpace(r.Data.Token)
	if ticket == "" {
		return "", fmt.Errorf("出票响应中的票据为空")
	}
	return ticket, nil
}

// TyrzLogin 用 SSO 票据换 m 域 JWT。
func (c *Client) TyrzLogin(ctx context.Context, ssoToken string) (string, error) {
	ssoToken = strings.TrimSpace(ssoToken)
	if ssoToken == "" {
		return "", fmt.Errorf("SSO 票据为空")
	}
	u, _ := url.Parse(c.ep.TyrzLogin)
	headers := map[string]string{
		"User-Agent": authWebViewUA,
		"Accept":     "*/*",
		"Host":       u.Host,
		"Origin":     "https://m.mcloud.139.com",
		"Referer":    portalURL(c.ep.Portal, ssoToken, defaultSourceID),
		"activityid": "sign_in_3",
		"appversion": marketAppVersion,
	}
	for k, v := range c.h5SignatureHeaders(ctx, ssoToken) {
		headers[k] = v
	}
	body := map[string]any{
		"token": ssoToken, "openAccount": 0, "marketName": "sign_in_3", "sourceId": defaultSourceID,
	}

	resp, err := c.PostJSON(ctx, c.ep.TyrzLogin, headers, body, WithoutRetries(), WithTimeout(25*time.Second))
	if err != nil {
		return "", err
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return "", fmt.Errorf("JWT 登录 HTTP %d", resp.Status)
	}
	var result struct {
		Code    *int   `json:"code"`
		Msg     string `json:"msg"`
		Message string `json:"message"`
		Result  struct {
			Token string `json:"token"`
		} `json:"result"`
	}
	if err := json.Unmarshal(resp.Body, &result); err != nil {
		return "", fmt.Errorf("解析 JWT 登录响应失败: %w", err)
	}
	if result.Code != nil && *result.Code == 0 && strings.TrimSpace(result.Result.Token) != "" {
		return strings.TrimSpace(result.Result.Token), nil
	}
	if result.Code != nil {
		message := strings.TrimSpace(result.Msg)
		if message == "" {
			message = strings.TrimSpace(result.Message)
		}
		if *result.Code == 4006 || *result.Code == 90001 {
			if strings.Contains(message, "登录") || *result.Code == 4006 {
				return "", fmt.Errorf("%w（tyrzLogin code=%d %s）", ErrCredentialExpired, *result.Code, message)
			}
		}
		return "", fmt.Errorf("JWT 登录失败：code=%d %s", *result.Code, message)
	}
	return "", fmt.Errorf("JWT 登录响应缺少 token")
}

// h5SignatureHeaders 复刻活动页 JS 的签名头：salt + requestId + timestamp + nonce + salt 的 MD5。
func (c *Client) h5SignatureHeaders(ctx context.Context, ssoToken string) map[string]string {
	requestID, nonce := newUUID(), newUUID()
	timestamp := strconv.FormatInt(c.serverTimeMillis(ctx), 10)
	sum := md5.Sum([]byte(h5SignatureSalt + requestID + timestamp + nonce + h5SignatureSalt))
	return map[string]string{
		"Content-Type": "application/json;charset=UTF-8",
		"x-request-id": requestID,
		"x-timestamp":  timestamp,
		"x-nonce":      nonce,
		"x-signature":  hex.EncodeToString(sum[:]),
		"showLoading":  "true",
		"Referer":      portalURL(c.ep.Portal, ssoToken, defaultSourceID),
	}
}

// serverTimeMillis 取上游秒表；取不到时按官方 H5 的做法回落本地时间。
func (c *Client) serverTimeMillis(ctx context.Context) int64 {
	reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	resp, err := c.Get(reqCtx, c.ep.ServerTime, map[string]string{
		"User-Agent": authWebViewUA,
		"Accept":     "*/*",
	}, WithTimeout(3*time.Second))
	if err == nil && resp.Status == 200 {
		var value struct {
			Code   *int        `json:"code"`
			Result json.Number `json:"result"`
		}
		if json.Unmarshal(resp.Body, &value) == nil && value.Code != nil && *value.Code == 0 {
			if ms, err := value.Result.Int64(); err == nil && ms > 0 {
				return ms
			}
		}
	}
	return time.Now().UnixMilli()
}

// RefreshResult 是 APP 侧 authorization 刷新的结果。
type RefreshResult struct {
	Authorization string
	AuthBase64    string
	Token         string
	Phone         string
	Platform      string
	ExpireAt      int64
	SSOToken      string
}

// RefreshAuthorization 走 APP refreshToken 通道换一份新的 authorization。
// 只有「解密成功 + 拿到新 token + 出票验证通过」才返回结果，调用方据此决定是否落库。
func (c *Client) RefreshAuthorization(ctx context.Context, authorization, phone, userDomainID string) (*RefreshResult, error) {
	authorization = ensureBasicAuth(authorization)
	if authorization == "" {
		return nil, fmt.Errorf("authorization 为空")
	}
	phone = strings.TrimSpace(phone)
	if phone == "" {
		return nil, fmt.Errorf("手机号为空")
	}
	encrypted, err := encryptAppRefresh(`{"clientType":"414"}`)
	if err != nil {
		return nil, fmt.Errorf("加密刷新请求失败: %w", err)
	}
	deviceInfo := fmt.Sprintf("1|127.0.0.1|1|12.5.4|Xiaomi|23049RAD8C|%s|02-00-00-00-00-00|android 13", appRefreshDeviceID)
	headers := map[string]string{
		"Authorization":     authorization,
		"Content-Type":      "application/json; charset=UTF-8",
		"User-Agent":        authOkHTTPUA,
		"x-nettype":         "1",
		"x-deviceinfo":      deviceInfo,
		"x-yun-client-info": deviceInfo,
		"x-svctype":         "1",
		"x-yun-uni":         strings.TrimSpace(userDomainID),
		"hcy-cool-flag":     "1",
	}
	resp, err := c.Do(ctx, "POST", c.ep.AppRefresh, headers, encrypted, WithoutRetries(), WithTimeout(25*time.Second))
	if err != nil {
		return nil, fmt.Errorf("刷新 authorization 请求失败: %w", err)
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return nil, fmt.Errorf("刷新 authorization HTTP %d", resp.Status)
	}
	plain := normalizeJSONString(string(resp.Body))
	if plain == "" {
		return nil, fmt.Errorf("刷新 authorization 响应为空")
	}
	decrypted, err := decryptAppRefresh(plain)
	if err != nil {
		return nil, fmt.Errorf("解密刷新响应失败: %w", err)
	}
	token, err := parseRefreshToken(decrypted)
	if err != nil {
		return nil, err
	}
	auth := generateAuthorization(token, phone, "mobile")
	parsed, err := ParseAuthorization(auth)
	if err != nil {
		return nil, err
	}
	sso, err := c.QuerySpecToken(ctx, auth, phone, targetSourceID)
	if err != nil {
		return nil, fmt.Errorf("刷新后的 authorization 验证失败: %w", err)
	}
	return &RefreshResult{
		Authorization: parsed.Authorization,
		AuthBase64:    parsed.AuthBase64,
		Token:         parsed.Token,
		Phone:         parsed.Phone,
		Platform:      parsed.Platform,
		ExpireAt:      parsed.ExpireAt,
		SSOToken:      sso,
	}, nil
}

// JWTExpiry 读出 JWT 的 exp；解析不出来时返回 false。
func JWTExpiry(token string) (time.Time, bool) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) < 2 {
		return time.Time{}, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, false
	}
	var claims struct {
		Exp json.Number `json:"exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return time.Time{}, false
	}
	seconds, err := claims.Exp.Int64()
	if err != nil || seconds <= 0 {
		return time.Time{}, false
	}
	return time.Unix(seconds, 0), true
}

// UserDomainIDFromJWT 取出 JWT 里的租户号（sub.userDomainId）。
// APP 续期接口把它放在 x-yun-uni 头里，缺失时上游可能拒绝刷新。
func UserDomainIDFromJWT(token string) string {
	return userDomainIDFromJWT(token)
}

// userDomainIDFromJWT 取 sub.userDomainId，写进 cookie 供老接口识别租户。
func userDomainIDFromJWT(token string) string {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) < 2 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Sub json.RawMessage `json:"sub"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil || len(claims.Sub) == 0 {
		return ""
	}
	var nested struct {
		UserDomainID string `json:"userDomainId"`
	}
	if err := json.Unmarshal(claims.Sub, &nested); err == nil && strings.TrimSpace(nested.UserDomainID) != "" {
		return strings.TrimSpace(nested.UserDomainID)
	}
	var asString string
	if err := json.Unmarshal(claims.Sub, &asString); err == nil {
		var inner struct {
			UserDomainID string `json:"userDomainId"`
		}
		if json.Unmarshal([]byte(asString), &inner) == nil {
			return strings.TrimSpace(inner.UserDomainID)
		}
	}
	return ""
}

func generateAuthorization(token, phone, platform string) string {
	raw := fmt.Sprintf("%s:%s:%s", platform, phone, token)
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(raw))
}

func ensureBasicAuth(value string) string {
	value = strings.TrimSpace(value)
	value = strings.Trim(value, `"`)
	if value == "" {
		return ""
	}
	if len(value) >= 6 && strings.EqualFold(value[:6], "Basic ") {
		return "Basic " + strings.TrimSpace(value[6:])
	}
	return "Basic " + value
}

func normalizeJSONString(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	var decoded string
	if err := json.Unmarshal([]byte(value), &decoded); err == nil {
		return strings.TrimSpace(decoded)
	}
	return strings.Trim(value, `"`)
}

func parseRefreshToken(decrypted string) (string, error) {
	decrypted = strings.TrimSpace(decrypted)
	if decrypted == "" {
		return "", fmt.Errorf("刷新响应为空")
	}
	var payload struct {
		Success bool   `json:"success"`
		Code    string `json:"code"`
		Message string `json:"message"`
		Data    struct {
			Token     string `json:"token"`
			AuthToken string `json:"authToken"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(decrypted), &payload); err == nil {
		if payload.Code == "05050006" {
			return "", ErrCredentialExpired
		}
		if !payload.Success {
			if payload.Message != "" || payload.Code != "" {
				return "", fmt.Errorf("刷新 authorization 业务失败: code=%s, message=%s", payload.Code, payload.Message)
			}
			return "", fmt.Errorf("刷新 authorization 业务失败")
		}
		token := strings.TrimSpace(payload.Data.Token)
		if token == "" {
			token = strings.TrimSpace(payload.Data.AuthToken)
		}
		if token == "" {
			return "", fmt.Errorf("刷新响应未包含 token")
		}
		return token, nil
	}
	// 少数情况下上游直接返回明文 authToken。
	return decrypted, nil
}

func appRefreshKey() []byte { return []byte(defaultAppRefreshKey) }

func encryptAppRefresh(plaintext string) (string, error) {
	block, err := aes.NewCipher(appRefreshKey())
	if err != nil {
		return "", err
	}
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return "", err
	}
	padded := pkcs7Pad([]byte(plaintext), aes.BlockSize)
	ciphertext := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded)
	return base64.StdEncoding.EncodeToString(append(iv, ciphertext...)), nil
}

func decryptAppRefresh(cipherB64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cipherB64))
	if err != nil {
		return "", err
	}
	if len(raw) < aes.BlockSize*2 {
		return "", fmt.Errorf("密文长度不足")
	}
	iv, data := raw[:aes.BlockSize], raw[aes.BlockSize:]
	if len(data)%aes.BlockSize != 0 {
		return "", fmt.Errorf("密文块长度非法")
	}
	block, err := aes.NewCipher(appRefreshKey())
	if err != nil {
		return "", err
	}
	plain := make([]byte, len(data))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, data)
	plain, err = pkcs7Unpad(plain, aes.BlockSize)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(plain), "\x00"), nil
}

func pkcs7Pad(data []byte, blockSize int) []byte {
	padding := blockSize - len(data)%blockSize
	out := make([]byte, len(data)+padding)
	copy(out, data)
	for i := len(data); i < len(out); i++ {
		out[i] = byte(padding)
	}
	return out
}

func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, fmt.Errorf("PKCS7 数据长度非法")
	}
	padding := int(data[len(data)-1])
	if padding == 0 || padding > blockSize || padding > len(data) {
		return nil, fmt.Errorf("PKCS7 padding 非法")
	}
	for _, b := range data[len(data)-padding:] {
		if int(b) != padding {
			return nil, fmt.Errorf("PKCS7 padding 不一致")
		}
	}
	return data[:len(data)-padding], nil
}

func sleepContext(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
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
