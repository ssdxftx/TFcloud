package caiyun

// 数美设备指纹（风控层）。
//
// 移动云盘的签到活动页由数美提供设备指纹：页面内的 fp.min.js 采集浏览器特征，
// 编码后 POST 到 deviceprofile/v4 换取一个 B 开头的 deviceId，同时把 deviceId 与
// smid 写进 document.cookie（.thumbcache_<md5(organization)> 与 smidV2）。
// 之后所有活动接口都要求在请求头里带同一个 deviceId，服务端用它做设备风控。
//
// 这里实现的是「不采集浏览器特征的最小可用协议」：用固定的一套 Android WebView
// 身份（UA + clientInfo 同源）注册设备，并把 SDK 的 cookie 播种复刻出来。
// 抢兑用的滑块题解、Chrome TLS 指纹不在此列。

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	mathrand "math/rand"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// 设备指纹服务（数美）与 SDK 组织标识：随前端下发的公开常量。
	defaultDeviceProfileURL = "https://slw.h5cmpassport.com:9090/deviceprofile/v4"
	deviceOrganization      = "FXlyfmWg2AzwbrxDKSv5"
	deviceAppID             = "default"
	deviceRSAPublicKey      = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC8KHAcHbkCn5rxGgGJE+07tY+pt86D/oZ7sA51FaEBv2jgno2TI9zHJVYKJynmiKpixgwUcv93EfWIrU/p/UCs5Vu+odS3I4UBp3R7IZ1A0W01FkumAHYW2PQpMm8ueQKPLUq/idkpG/9b2JDv/qU+Ks36nbUPwlW4CjdfrV+V9QIDAQAB"

	// 设备注册时上报的来源页，与签到入口保持一致，减少风控侧的不一致信号。
	registrationPageURL = "https://m.mcloud.139.com/portal/mobilecloud/index.html?path=newsignin"

	// 客户端版本号：UA 里的 App 版本与活动接口的 appVersion 头。
	// 三者必须同源（上游签到路径：UA MCloudApp/13.2.5、appVersion 13.2.5.0、
	// clientVersion 13.2.5），否则头里的版本号互相矛盾，是风控侧的一致性信号。
	appVersionUA     = "13.2.5"
	marketAppVersion = "13.2.5.0"
	marketClientVer  = "13.2.5"

	// SDK 里固定的 os 字段。
	deviceProfileOS = "web"
)

// DeviceModel 是一套自洽的 Android 机型身份：UA、clientInfo、分辨率同源。
type DeviceModel struct {
	Brand      string
	Model      string
	Build      string
	Android    string
	Chrome     string
	Resolution string
}

var deviceModels = []DeviceModel{
	{Brand: "OnePlus", Model: "23127HN0CC", Build: "UKQ1.230917.001", Android: "14", Chrome: "143.0.7499.146", Resolution: "1264X2780"},
	{Brand: "Redmi", Model: "24053PY09C", Build: "UP1A.231005.007", Android: "14", Chrome: "142.0.6522.118", Resolution: "1220X2712"},
	{Brand: "Redmi", Model: "23049RAD8C", Build: "TKQ1.221114.001", Android: "13", Chrome: "143.0.7499.146", Resolution: "1220X2712"},
	{Brand: "OnePlus", Model: "PGP110", Build: "UKQ1.230917.001", Android: "14", Chrome: "141.0.6464.127", Resolution: "1240X2772"},
	{Brand: "realme", Model: "RMXP4721", Build: "UKQ1.230917.001", Android: "14", Chrome: "143.0.7499.146", Resolution: "1264X2780"},
	{Brand: "Xiaomi", Model: "M2012K10C", Build: "RP1A.200720.011", Android: "11", Chrome: "142.0.6522.118", Resolution: "1080X2400"},
	{Brand: "vivo", Model: "V2324A", Build: "UP1A.231005.007", Android: "14", Chrome: "143.0.7499.146", Resolution: "1260X2800"},
	{Brand: "Redmi", Model: "RE58B1", Build: "TKQ1.221114.001", Android: "13", Chrome: "140.0.6385.82", Resolution: "1080X2400"},
	{Brand: "Xiaomi", Model: "22081212C", Build: "UKQ1.230917.001", Android: "14", Chrome: "143.0.7499.146", Resolution: "1220X2712"},
	{Brand: "HONOR", Model: "LLY-AN00", Build: "HONORLLY-AN00", Android: "14", Chrome: "142.0.6522.118", Resolution: "1200X2640"},
}

// DeviceIdentity 是一次设备注册的完整结果。
type DeviceIdentity struct {
	DeviceID   string      // B 前缀的数美 deviceId，用于请求头
	SMID       string      // 与注册请求同源的 smid，写入 cookie
	Profile    DeviceModel // 机型身份
	UserAgent  string
	Registered bool // false 表示注册失败，用的是本地兜底身份
}

// IntSource 是 math/rand 的最小接口，便于测试固定机型。
type IntSource interface{ Intn(n int) int }

// PickDeviceModel 随机挑一套机型身份；随机源可注入，便于测试固定。
func PickDeviceModel(rnd IntSource) DeviceModel {
	if rnd == nil {
		return deviceModels[mathrand.Intn(len(deviceModels))]
	}
	return deviceModels[rnd.Intn(len(deviceModels))]
}

// UserAgentFor 由机型身份生成 Android WebView UA。
func UserAgentFor(model DeviceModel) string {
	return fmt.Sprintf(
		"Mozilla/5.0 (Linux; Android %s; %s Build/%s; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/%s Mobile Safari/537.36 MCloudApp/%s AppLanguage/zh-CN",
		model.Android, model.Model, model.Build, model.Chrome, appVersionUA,
	)
}

// ClientInfoFor 生成 x-yun-client-info。第 7 段是设备标识，必须与 deviceId 一致，
// 否则头里两处设备身份互相矛盾（上游原实现这里写死了另一串 ID）。
func ClientInfoFor(model DeviceModel, deviceID string) string {
	return fmt.Sprintf("6|127.0.0.1|1|%s|%s|%s|%s|02-00-00-00-00-00|android %s|%s|zh||||032|0|",
		appVersionUA, model.Brand, model.Model, strings.ToUpper(CookieDeviceValue(deviceID)),
		model.Android, model.Resolution)
}

// NormalizeDeviceID 统一成接口要求的 B 前缀形式。
func NormalizeDeviceID(deviceID string) string {
	deviceID = strings.TrimSpace(deviceID)
	if deviceID == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToUpper(deviceID[:1]), "B") {
		return deviceID
	}
	return "B" + deviceID
}

// CookieDeviceValue 返回 .thumbcache_* cookie 使用的不带 B 前缀形式。
func CookieDeviceValue(deviceID string) string {
	deviceID = strings.TrimSpace(deviceID)
	if deviceID == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToUpper(deviceID[:1]), "B") {
		return deviceID[1:]
	}
	return deviceID
}

// DeviceCookieName 由 SDK 组织标识派生，与账号无关。
func DeviceCookieName() string { return ".thumbcache_" + md5Hex(deviceOrganization) }

// SeedDeviceCookies 复刻 SDK 把设备身份写入 document.cookie 的行为。
func SeedDeviceCookies(jar http.CookieJar, pageURL, deviceID, smid string) {
	if jar == nil || strings.TrimSpace(deviceID) == "" {
		return
	}
	u, err := url.Parse(pageURL)
	if err != nil || u.Hostname() == "" {
		return
	}
	cookies := []*http.Cookie{{
		Name:   DeviceCookieName(),
		Value:  url.QueryEscape(CookieDeviceValue(deviceID)),
		Path:   "/",
		Secure: u.Scheme == "https",
	}}
	if smid != "" {
		cookies = append(cookies, &http.Cookie{Name: "smidV2", Value: smid, Path: "/", Secure: u.Scheme == "https"})
	}
	jar.SetCookies(u, cookies)
}

// FallbackDeviceIdentity 在设备注册失败时给出一份格式合法的本地身份，
// 让签到请求仍然带上一个稳定的 deviceId（上游对缺头更敏感）。
func FallbackDeviceIdentity(model DeviceModel) DeviceIdentity {
	raw := make([]byte, 16)
	if _, err := cryptorand.Read(raw); err != nil {
		return DeviceIdentity{Profile: model, UserAgent: UserAgentFor(model)}
	}
	return DeviceIdentity{
		DeviceID:  NormalizeDeviceID(strings.ToUpper(hex.EncodeToString(raw))),
		Profile:   model,
		UserAgent: UserAgentFor(model),
	}
}

type deviceProfileRequest struct {
	AppID        string `json:"appId"`
	Organization string `json:"organization"`
	EP           string `json:"ep"`
	Data         string `json:"data"`
	OS           string `json:"os"`
	Encode       int    `json:"encode"`
	Compress     int    `json:"compress"`
}

type deviceProfileResponse struct {
	Code   int    `json:"code"`
	Msg    string `json:"msg"`
	Detail struct {
		DeviceID string `json:"deviceId"`
	} `json:"detail"`
}

// RegisterDevice 调用 deviceprofile/v4 换 deviceId，并返回同源的 smid。
func RegisterDevice(ctx context.Context, client *http.Client, endpoint, userAgent string, model DeviceModel) (DeviceIdentity, error) {
	identity := DeviceIdentity{Profile: model, UserAgent: userAgent}
	if client == nil {
		client = http.DefaultClient
	}
	if strings.TrimSpace(endpoint) == "" {
		endpoint = defaultDeviceProfileURL
	}
	if strings.TrimSpace(userAgent) == "" {
		userAgent = UserAgentFor(model)
		identity.UserAgent = userAgent
	}

	payload, smid, err := buildDeviceProfilePayload(userAgent)
	if err != nil {
		return identity, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewBufferString(payload))
	if err != nil {
		return identity, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Content-Type", "application/json;charset=UTF-8")
	req.Header.Set("Origin", "https://m.mcloud.139.com")
	req.Header.Set("Referer", registrationPageURL)
	req.Header.Set("X-Requested-With", "com.chinamobile.mcloud")
	req.Header.Set("Accept-Language", "zh,zh-CN;q=0.9,en-US;q=0.8,en;q=0.7")

	resp, err := client.Do(req)
	if err != nil {
		return identity, fmt.Errorf("设备指纹注册请求失败: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return identity, fmt.Errorf("读取设备指纹响应失败: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return identity, fmt.Errorf("设备指纹注册 HTTP %d", resp.StatusCode)
	}
	var result deviceProfileResponse
	if err := json.Unmarshal(body, &result); err != nil {
		return identity, fmt.Errorf("解析设备指纹响应失败: %w", err)
	}
	if result.Code != 1100 || strings.TrimSpace(result.Detail.DeviceID) == "" {
		message := strings.TrimSpace(result.Msg)
		if message == "" {
			message = "响应缺少 deviceId"
		}
		return identity, fmt.Errorf("设备指纹注册失败（code=%d）：%s", result.Code, message)
	}
	// 官方 SDK 的 getDeviceId 无条件加 B 前缀。
	identity.DeviceID = "B" + strings.TrimSpace(result.Detail.DeviceID)
	identity.SMID = smid
	identity.Registered = true
	return identity, nil
}

// buildDeviceProfilePayload 生成注册请求体，同时返回参与注册的 smid。
func buildDeviceProfilePayload(userAgent string) (string, string, error) {
	started := time.Now()
	uid := newUUID()
	ep, err := rsaEncryptBase64(uid)
	if err != nil {
		return "", "", err
	}
	smid := newSMID(uid)
	profile := map[string]any{
		"protocol": sdkConf.Protocol, "organization": deviceOrganization,
		"appId": deviceAppID, "os": deviceProfileOS, "version": "3.0.0", "sdkver": "3.0.0",
		"box": "", "rtype": "all", "smid": smid, "subVersion": "1.0.0",
		"time": time.Since(started).Milliseconds(), "ua": userAgent, "url": registrationPageURL,
	}
	encoded, err := encodeSDKData(profile, uid)
	if err != nil {
		return "", "", fmt.Errorf("编码设备指纹失败: %w", err)
	}
	payload, err := json.Marshal(deviceProfileRequest{
		AppID: deviceAppID, Organization: deviceOrganization, EP: ep, Data: encoded,
		OS: deviceProfileOS, Encode: 5, Compress: 2,
	})
	if err != nil {
		return "", "", err
	}
	return string(payload), smid, nil
}

func rsaEncryptBase64(plaintext string) (string, error) {
	der, err := base64.StdEncoding.DecodeString(deviceRSAPublicKey)
	if err != nil {
		return "", err
	}
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return "", err
	}
	pub, ok := key.(*rsa.PublicKey)
	if !ok {
		return "", fmt.Errorf("设备指纹公钥类型不正确")
	}
	ciphertext, err := rsa.EncryptPKCS1v15(cryptorand.Reader, pub, []byte(plaintext))
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// newSMID 复刻 SDK 的 smid 生成：时间戳 + MD5(uid) + 校验位。
func newSMID(uid string) string {
	base := time.Now().In(chinaTimeZone()).Format("20060102150405") + md5Hex(uid) + "00"
	check := md5Hex("smsk_web_" + base)[:14]
	return base + check + "0"
}

func chinaTimeZone() *time.Location {
	return time.FixedZone("GMT+8", 8*60*60)
}

// newUUID 生成 v4 UUID（不引入第三方依赖）。
func newUUID() string {
	buf := make([]byte, 16)
	if _, err := cryptorand.Read(buf); err != nil {
		// 随机源不可用时退化为时间派生值，调用方仍会拿到 16 字节。
		now := time.Now().UnixNano()
		for i := range buf {
			buf[i] = byte(now >> (8 * (i % 8)))
		}
	}
	buf[6] = (buf[6] & 0x0f) | 0x40
	buf[8] = (buf[8] & 0x3f) | 0x80
	h := hex.EncodeToString(buf)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}
