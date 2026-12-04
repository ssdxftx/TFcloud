package caiyun

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestNormalizeDeviceID(t *testing.T) {
	cases := map[string]string{
		"":                 "",
		"  abc  ":          "Babc",
		"Babc":             "Babc",
		"babc":             "babc",
		"BCFF2BBA6881DD8E": "BCFF2BBA6881DD8E",
		"7F0E4C1B9A2D3E5F": "B7F0E4C1B9A2D3E5F",
	}
	for input, want := range cases {
		if got := NormalizeDeviceID(input); got != want {
			t.Errorf("NormalizeDeviceID(%q) = %q, 期望 %q", input, got, want)
		}
	}
	if got := CookieDeviceValue("BABC123"); got != "ABC123" {
		t.Errorf("CookieDeviceValue 应去掉 B 前缀，得到 %q", got)
	}
	if got := CookieDeviceValue("ABC123"); got != "ABC123" {
		t.Errorf("CookieDeviceValue 不应改动无前缀值，得到 %q", got)
	}
}

func TestDeviceCookieNameIsOrganizationScoped(t *testing.T) {
	name := DeviceCookieName()
	if !strings.HasPrefix(name, ".thumbcache_") {
		t.Fatalf("cookie 名不符合 SDK 约定: %q", name)
	}
	if name != ".thumbcache_"+md5Hex(deviceOrganization) {
		t.Fatalf("cookie 名应由 organization 派生，得到 %q", name)
	}
	if len(name) != len(".thumbcache_")+32 {
		t.Fatalf("cookie 名长度异常: %q", name)
	}
}

func TestSeedDeviceCookies(t *testing.T) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	SeedDeviceCookies(jar, "https://m.mcloud.139.com/", "BCFF2BBA6881", "smid-value")
	u, _ := url.Parse("https://m.mcloud.139.com/portal")
	got := map[string]string{}
	for _, cookie := range jar.Cookies(u) {
		got[cookie.Name] = cookie.Value
	}
	if got[DeviceCookieName()] != "CFF2BBA6881" {
		t.Errorf("设备 cookie 值应为去掉 B 前缀并转义的形式，得到 %q", got[DeviceCookieName()])
	}
	if got["smidV2"] != "smid-value" {
		t.Errorf("smidV2 cookie 未写入: %q", got["smidV2"])
	}

	// 无 deviceId 时不得写入任何 cookie。
	empty, _ := cookiejar.New(nil)
	SeedDeviceCookies(empty, "https://m.mcloud.139.com/", "", "x")
	if cookies := empty.Cookies(u); len(cookies) != 0 {
		t.Fatalf("空 deviceId 不应写入 cookie，得到 %d 个", len(cookies))
	}
}

func TestClientInfoMatchesDeviceIdentity(t *testing.T) {
	model := deviceModels[3]
	info := ClientInfoFor(model, "BABC123DEF")
	for _, want := range []string{model.Brand, model.Model, model.Android, model.Resolution, "ABC123DEF"} {
		if !strings.Contains(info, want) {
			t.Errorf("clientInfo 缺少 %q: %s", want, info)
		}
	}
	if strings.Contains(info, "|BABC123DEF|") {
		t.Errorf("clientInfo 里的设备标识不应带 B 前缀: %s", info)
	}
	if fields := strings.Split(info, "|"); len(fields) != 17 {
		t.Errorf("clientInfo 字段数应为 17（含末尾空段），得到 %d: %s", len(fields), info)
	}
	if !strings.Contains(ClientInfoFor(model, "BABC123DEF"), "127.0.0.1") {
		t.Errorf("clientInfo 应保留固定 IP 段以对齐上游格式")
	}
}

func TestDeviceIdentityKeepsModelWhenRegistrationOmitsProfile(t *testing.T) {
	model := deviceModels[2]
	client := NewClient(WithDeviceIdentity(DeviceIdentity{
		DeviceID:  "BOLDDEVICE",
		SMID:      "smid-old",
		UserAgent: UserAgentFor(model),
		Profile:   model,
	}))
	client.SetDeviceIdentity(DeviceIdentity{
		DeviceID:  "BNEWDEVICE",
		SMID:      "smid-new",
		UserAgent: UserAgentFor(model),
	})
	if client.Model().Model != model.Model {
		t.Fatalf("注册回调未保留机型: %+v", client.Model())
	}
	headers := client.baseHeaders("https://m.mcloud.139.com/ycloud/signin/page/infoV3", nil)
	info := headers["X-Yun-Client-Info"]
	for _, want := range []string{model.Brand, model.Model, model.Android, model.Resolution} {
		if !strings.Contains(info, want) {
			t.Fatalf("clientInfo 丢失机型字段 %q: %s", want, info)
		}
	}
	if strings.Contains(info, "|android ||") {
		t.Fatalf("clientInfo 不应出现空机型段: %s", info)
	}
}

func TestUserAgentForUsesModelFields(t *testing.T) {
	model := deviceModels[0]
	ua := UserAgentFor(model)
	if !strings.Contains(ua, model.Model) || !strings.Contains(ua, model.Build) ||
		!strings.Contains(ua, "Android "+model.Android) || !strings.Contains(ua, model.Chrome) {
		t.Fatalf("UA 与机型不一致: %s", ua)
	}
	if !strings.Contains(ua, "MCloudApp/"+appVersionUA) {
		t.Fatalf("UA 缺少客户端标识: %s", ua)
	}
}

func TestRegisterDevice(t *testing.T) {
	var captured deviceProfileRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("设备注册必须是 POST，得到 %s", r.Method)
		}
		if ua := r.Header.Get("User-Agent"); !strings.Contains(ua, "MCloudApp/") {
			t.Errorf("注册请求 UA 不符合 WebView 形态: %q", ua)
		}
		if r.Header.Get("Origin") != "https://m.mcloud.139.com" {
			t.Errorf("注册请求缺少 Origin: %q", r.Header.Get("Origin"))
		}
		raw, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(raw, &captured); err != nil {
			t.Errorf("注册请求体不是 JSON: %v", err)
		}
		_, _ = w.Write([]byte(`{"code":1100,"detail":{"deviceId":"raw-device-1"}}`))
	}))
	defer server.Close()

	model := deviceModels[1]
	identity, err := RegisterDevice(context.Background(), server.Client(), server.URL, UserAgentFor(model), model)
	if err != nil {
		t.Fatalf("注册失败: %v", err)
	}
	if identity.DeviceID != "Braw-device-1" {
		t.Errorf("deviceId 应按 SDK 规则加 B 前缀，得到 %q", identity.DeviceID)
	}
	if identity.SMID == "" || len(identity.SMID) != 63 {
		t.Errorf("smid 结构异常（应为 14 位时间 + 32 位 MD5 + 2 + 14 位校验 + 1）: %q", identity.SMID)
	}
	if !identity.Registered {
		t.Error("注册成功时 Registered 应为 true")
	}
	if captured.AppID != deviceAppID || captured.Organization != deviceOrganization {
		t.Errorf("注册请求缺少组织信息: %+v", captured)
	}
	if captured.Encode != 5 || captured.Compress != 2 || captured.OS != "web" {
		t.Errorf("注册请求编码参数不对: %+v", captured)
	}
	if captured.EP == "" || captured.Data == "" {
		t.Errorf("注册请求缺少 ep/data: %+v", captured)
	}
	if len(captured.Data)%32 != 0 {
		t.Errorf("data 应是 AES 整块十六进制，长度 %d", len(captured.Data))
	}
}

func TestRegisterDeviceRejectsUnexpectedCode(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"code":1101,"msg":"invalid organization"}`))
	}))
	defer server.Close()
	if _, err := RegisterDevice(context.Background(), server.Client(), server.URL, "", DeviceModel{}); err == nil ||
		!strings.Contains(err.Error(), "1101") {
		t.Fatalf("非 1100 响应必须报错并带上游 code，得到 %v", err)
	}
}

func TestPickDeviceModelWithSource(t *testing.T) {
	fixed := fixedInt(2)
	if got := PickDeviceModel(fixed); got != deviceModels[2] {
		t.Fatalf("固定随机源应选到第 3 套机型，得到 %+v", got)
	}
	if got := PickDeviceModel(nil); got.Model == "" {
		t.Fatal("默认随机源也要返回完整机型")
	}
}

type fixedInt int

func (f fixedInt) Intn(int) int { return int(f) }
