package plugins

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"html"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/text/encoding/simplifiedchinese"

	"tfcloud/internal/sign"
)

const (
	cloud189WebURL     = "https://cloud.189.cn"
	cloud189AuthURL    = "https://open.e.189.cn"
	cloud189APIURL     = "https://api.cloud.189.cn"
	cloud189AppID      = "8025431004"
	cloud189ClientType = "10020"
	cloud189ReturnURL  = "https://m.cloud.189.cn/zhuanti/2020/loginErrorPc/index.html"
	cloud189UA         = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/87.0.4280.88 Safari/537.36"
)

var (
	cloud189CaptchaPattern   = regexp.MustCompile(`(?i)name=['"]captchaToken['"][^>]*value=['"]([^'"]+)['"]`)
	cloud189LtPattern        = regexp.MustCompile(`(?i)\blt\s*=\s*["']([^"']+)["']`)
	cloud189ParamPattern     = regexp.MustCompile(`(?i)\bparamId\s*=\s*["']([^"']+)["']`)
	cloud189ReqPattern       = regexp.MustCompile(`(?i)\breqId\s*=\s*["']([^"']+)["']`)
	cloud189AutoLoginPattern = regexp.MustCompile(`(?i)href\s*=\s*['"]([^'"]*autoLogin[^'"]*)['"]`)
	cloud189RSAKeyPattern    = regexp.MustCompile(`(?i)id=["']j_rsaKey["'][^>]*value=["']([^"']+)["']`)
)

type Cloud189 struct{ http *sign.HTTP }

func NewCloud189(h *sign.HTTP) *Cloud189 { return &Cloud189{http: h} }

func (p *Cloud189) Metadata() sign.Metadata {
	return sign.Metadata{
		Code: "cloud189", Name: "天翼云盘", Version: "0.1.0",
		Description:     "天翼云盘账号登录与每日签到",
		CredentialTypes: []string{"account_password"},
		Status:          "ready",
	}
}

func (p *Cloud189) CredentialRules() []sign.CredentialRule {
	return []sign.CredentialRule{{Key: "username", Required: true}, {Key: "password", Required: true}}
}

func (p *Cloud189) SupportedActions() []string { return []string{"daily_sign"} }

func (p *Cloud189) ValidateAccount(ctx context.Context, creds map[string]any) (*sign.Profile, error) {
	profile, _, err := p.ValidateAccountWithRefresh(ctx, creds)
	return profile, err
}

func (p *Cloud189) ValidateAccountWithRefresh(ctx context.Context, creds map[string]any) (*sign.Profile, map[string]any, error) {
	c := newCloud189Client(p.http, creds)
	session, err := c.authenticate(ctx)
	if err != nil {
		return nil, nil, err
	}
	loginName := c.maskedLoginName(session)
	profile := &sign.Profile{
		ExternalID:  c.accountIdentifier(),
		DisplayName: loginName,
		Extra: map[string]any{
			"login_name":        loginName,
			"provider":          "天翼云盘",
			"login_verified_by": "session",
		},
	}
	return profile, c.refreshed(), nil
}

func (p *Cloud189) Execute(ctx context.Context, c *sign.Context) (*sign.Result, error) {
	client := newCloud189Client(p.http, c.Credentials)
	rec, err := client.dailySign(ctx)
	if err != nil {
		return nil, err
	}
	status := "succeeded"
	if rec.Status == "failed" {
		status = "failed"
	}
	result := &sign.Result{
		Status: status, Message: rec.Message, Records: []sign.Record{rec},
		Summary: map[string]any{"storage_mb": rec.Rewards["storage_mb"]},
	}
	if refreshed := client.refreshed(); refreshed != nil {
		result.Credentials = refreshed
	}
	return result, nil
}

type cloud189Client struct {
	http    *sign.HTTP
	creds   map[string]any
	session map[string]any
	changed bool
}

// cloud189CookieJar 复刻 PHP 客户端的全局 Cookie 表：189 域内签发的
// host-only Cookie 也要能被 open.e.189.cn / m.cloud.189.cn 读取。
type cloud189CookieJar struct{ jar http.CookieJar }

func (j *cloud189CookieJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	if j == nil || j.jar == nil || u == nil {
		return
	}
	if cloud189Host(u.Hostname()) {
		rewritten := make([]*http.Cookie, 0, len(cookies))
		for _, cookie := range cookies {
			if cookie == nil {
				continue
			}
			copy := *cookie
			if copy.Domain == "" {
				copy.Domain = ".189.cn"
			}
			rewritten = append(rewritten, &copy)
		}
		j.jar.SetCookies(u, rewritten)
		return
	}
	j.jar.SetCookies(u, cookies)
}

func (j *cloud189CookieJar) Cookies(u *url.URL) []*http.Cookie {
	if j == nil || j.jar == nil {
		return nil
	}
	return j.jar.Cookies(u)
}

func cloud189Host(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	return host == "189.cn" || strings.HasSuffix(host, ".189.cn")
}

func newCloud189Client(h *sign.HTTP, creds map[string]any) *cloud189Client {
	client := *h.Client
	if jar, err := cookiejar.New(nil); err == nil {
		client.Jar = &cloud189CookieJar{jar: jar}
	}
	return &cloud189Client{http: &sign.HTTP{Client: &client}, creds: cloneMap(creds)}
}

func (c *cloud189Client) refreshed() map[string]any {
	if !c.changed {
		return nil
	}
	// _lt / _reqId 是登录页一次性参数，不写入账号凭据。
	delete(c.creds, "_lt")
	delete(c.creds, "_reqId")
	return c.creds
}

func (c *cloud189Client) assertCredentials() error {
	if strings.TrimSpace(sign.ValueString(c.creds["username"])) == "" || sign.ValueString(c.creds["password"]) == "" {
		return sign.Fail("PLUGIN_CREDENTIAL_INVALID", "天翼云盘账号和密码不能为空", 422)
	}
	return nil
}

func (c *cloud189Client) accountIdentifier() string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(sign.ValueString(c.creds["username"])))))
	return hex.EncodeToString(sum[:])[:24]
}

func (c *cloud189Client) maskedLoginName(session map[string]any) string {
	loginName := firstText(session["loginName"], c.creds["username"])
	if m := regexp.MustCompile(`^(\d{3})\d+(\d{4})$`).FindStringSubmatch(loginName); len(m) == 3 {
		return m[1] + "****" + m[2]
	}
	if idx := strings.Index(loginName, "@"); idx > 0 {
		name := loginName[:idx]
		if len([]rune(name)) > 2 {
			name = string([]rune(name)[:2])
		}
		return name + "***" + loginName[idx:]
	}
	return "天翼云盘账号"
}

func (c *cloud189Client) authenticate(ctx context.Context) (map[string]any, error) {
	if c.session != nil {
		return c.session, nil
	}
	if err := c.assertCredentials(); err != nil {
		return nil, err
	}

	accessToken := strings.TrimSpace(sign.ValueString(c.creds["access_token"]))
	expiresAt := int64(sign.ValueInt(c.creds["access_token_expires_at"]))
	if accessToken != "" && expiresAt > time.Now().Unix()+60 {
		session, err := c.getSession(ctx, map[string]string{"accessToken": accessToken}, false)
		if err != nil {
			return nil, err
		}
		if session != nil {
			c.session = session
			return session, nil
		}
	}

	if refreshToken := strings.TrimSpace(sign.ValueString(c.creds["refresh_token"])); refreshToken != "" {
		refreshed, err := c.refreshToken(ctx, refreshToken)
		if err != nil {
			return nil, err
		}
		if refreshed != nil {
			session, err := c.getSession(ctx, map[string]string{"accessToken": sign.ValueString(refreshed["access_token"])}, false)
			if err != nil {
				return nil, err
			}
			if session != nil {
				c.rememberTokens(sign.ValueString(refreshed["access_token"]), sign.ValueString(refreshed["refresh_token"]), sign.ValueInt(refreshed["expires_in"]))
				c.session = session
				return session, nil
			}
		}
	}

	redirectURL, err := c.passwordLogin(ctx,
		strings.TrimSpace(sign.ValueString(c.creds["username"])),
		sign.ValueString(c.creds["password"]))
	if err != nil {
		return nil, err
	}
	session, err := c.getSession(ctx, map[string]string{"redirectURL": redirectURL}, true)
	if err != nil {
		return nil, err
	}
	if session == nil {
		return nil, sign.Fail("CLOUD189_LOGIN_FAILED", "天翼云盘登录会话获取失败", 502)
	}
	c.rememberTokens(sign.ValueString(session["accessToken"]), sign.ValueString(session["refreshToken"]), 6*24*60*60)
	c.session = session
	return session, nil
}

func (c *cloud189Client) passwordLogin(ctx context.Context, username, password string) (string, error) {
	redirectURL, err := c.passwordLoginForPC(ctx, username, password)
	if err == nil {
		return redirectURL, nil
	}
	if !cloud189PCFallback(err) {
		return "", err
	}
	return c.passwordLoginForMobile(ctx, username, password)
}

func cloud189PCFallback(err error) bool {
	e, ok := err.(*sign.Error)
	if !ok {
		return false
	}
	switch e.Code {
	case "CLOUD189_LOGIN_FORM_CHANGED", "CLOUD189_ENCRYPT_CONFIG_INVALID", "CLOUD189_LOGIN_FAILED":
		return true
	}
	return false
}

func (c *cloud189Client) passwordLoginForPC(ctx context.Context, username, password string) (string, error) {
	form, err := c.getLoginForm(ctx)
	if err != nil {
		return "", err
	}
	confResp, err := c.http.PostForm(ctx, cloud189AuthURL+"/api/logbox/config/encryptConf.do", sign.RequestOptions{
		Headers: c.authHeaders(),
	})
	if err != nil {
		return "", err
	}
	if err := assertCloud189Available(confResp); err != nil {
		return "", err
	}
	encrypt := sign.Map(sign.Map(confResp.JSON["data"])["data"])
	if encrypt == nil {
		encrypt = sign.Map(confResp.JSON["data"])
	}
	pubKey := sign.ValueString(encrypt["pubKey"])
	prefix := sign.ValueString(encrypt["pre"])
	if _, ok := encrypt["pre"]; !ok || pubKey == "" {
		return "", sign.Fail("CLOUD189_ENCRYPT_CONFIG_INVALID", "天翼云盘登录公钥获取失败", 502)
	}
	encUser, err := rsaEncryptHex(pubKey, username)
	if err != nil {
		return "", sign.Fail("CLOUD189_LOGIN_ENCRYPT_FAILED", "天翼云盘登录信息加密失败", 500)
	}
	encPass, err := rsaEncryptHex(pubKey, password)
	if err != nil {
		return "", sign.Fail("CLOUD189_LOGIN_ENCRYPT_FAILED", "天翼云盘登录信息加密失败", 500)
	}
	form.Set("appKey", cloud189AppID)
	form.Set("accountType", "02")
	form.Set("validateCode", "")
	form.Set("dynamicCheck", "FALSE")
	form.Set("clientType", "1")
	form.Set("cb_SaveName", "3")
	form.Set("isOauth2", "false")
	form.Set("returnUrl", cloud189ReturnURL)
	form.Set("userName", prefix+encUser)
	form.Set("password", prefix+encPass)

	headers := c.authHeaders()
	headers["Referer"] = cloud189AuthURL
	headers["lt"] = sign.ValueString(c.creds["_lt"])
	headers["REQID"] = sign.ValueString(c.creds["_reqId"])

	resp, err := c.http.PostForm(ctx, cloud189AuthURL+"/api/logbox/oauth2/loginSubmit.do", sign.RequestOptions{
		Form:    form,
		Headers: headers,
	})
	if err != nil {
		return "", err
	}
	if err := assertCloud189Available(resp); err != nil {
		return "", err
	}
	if resp.JSON == nil {
		return "", sign.Fail("CLOUD189_LOGIN_FAILED", "天翼云盘登录返回格式错误", 502)
	}
	result, hasResult := resp.JSON["result"]
	if !hasResult || result == nil || sign.ValueInt(result) != 0 || sign.ValueString(resp.JSON["toUrl"]) == "" {
		message := firstText(resp.JSON["msg"], "登录失败")
		if strings.Contains(message, "验证码") || strings.Contains(message, "设备锁") || strings.Contains(message, "安全验证") {
			return "", sign.Fail("CLOUD189_INTERACTION_REQUIRED", "天翼云盘要求人工验证，请先在网页端完成验证或关闭设备锁", 409)
		}
		return "", sign.Fail("PLUGIN_CREDENTIAL_INVALID", "天翼云盘账号或密码不正确", 422)
	}
	return sign.ValueString(resp.JSON["toUrl"]), nil
}

func (c *cloud189Client) passwordLoginForMobile(ctx context.Context, username, password string) (string, error) {
	entry, err := c.http.Get(ctx, "https://m.cloud.189.cn/udb/udb_login.jsp", sign.RequestOptions{
		Query: url.Values{
			"pageId":      {"1"},
			"pageKey":     {"default"},
			"clientType":  {"wap"},
			"redirectURL": {"https://m.cloud.189.cn/zhuanti/2021/shakeLottery/index.html"},
		},
		Headers:        c.webHeaders(),
		FollowRedirect: true,
	})
	if err != nil {
		return "", err
	}
	if err := assertCloud189Available(entry); err != nil {
		return "", err
	}
	match := cloud189AutoLoginPattern.FindStringSubmatch(string(entry.Body))
	if len(match) < 2 {
		return "", sign.Fail("CLOUD189_LOGIN_FORM_CHANGED", "天翼云盘动态登录入口获取失败", 502)
	}
	autoLoginURL := html.UnescapeString(match[1])
	if !strings.HasPrefix(autoLoginURL, "http") {
		autoLoginURL = "https://m.cloud.189.cn/" + strings.TrimLeft(autoLoginURL, "/")
	}
	redirect, err := c.http.Get(ctx, autoLoginURL, sign.RequestOptions{Headers: c.webHeaders(), FollowRedirect: true})
	if err != nil {
		return "", err
	}
	if err := assertCloud189Available(redirect); err != nil {
		return "", err
	}
	effectiveURL := redirect.EffectiveURL
	if effectiveURL == "" {
		effectiveURL = autoLoginURL
	}
	parsed, err := url.Parse(effectiveURL)
	if err != nil || len(parsed.Query()) == 0 {
		return "", sign.Fail("CLOUD189_LOGIN_FORM_CHANGED", "天翼云盘动态登录参数获取失败", 502)
	}
	params := parsed.Query()

	confResp, err := c.http.PostForm(ctx, cloud189AuthURL+"/api/logbox/oauth2/wap/appConf.do", sign.RequestOptions{
		Query:   params,
		Headers: c.authHeaders(),
	})
	if err != nil {
		return "", err
	}
	if err := assertCloud189Available(confResp); err != nil {
		return "", err
	}
	conf := sign.Map(confResp.JSON["data"])
	if confResp.JSON == nil || sign.ValueString(confResp.JSON["result"]) != "0" || conf == nil {
		return "", sign.Fail("CLOUD189_LOGIN_FORM_CHANGED", "天翼云盘动态登录配置获取失败", 502)
	}
	for _, key := range []string{"lt", "returnUrl", "paramId"} {
		if sign.ValueString(conf[key]) == "" {
			return "", sign.Fail("CLOUD189_LOGIN_FORM_CHANGED", "天翼云盘动态登录配置不完整", 502)
		}
	}

	loginPath := regexp.MustCompile(`/index\.html$`).ReplaceAllString(parsed.Path, "/login.html")
	loginURL := parsed.Scheme + "://" + parsed.Host + loginPath
	if parsed.RawQuery != "" {
		loginURL += "?" + parsed.RawQuery
	}
	loginPage, err := c.http.Get(ctx, loginURL, sign.RequestOptions{Headers: c.authHeaders(), FollowRedirect: true})
	if err != nil {
		return "", err
	}
	if err := assertCloud189Available(loginPage); err != nil {
		return "", err
	}
	keyMatch := cloud189RSAKeyPattern.FindStringSubmatch(string(loginPage.Body))
	if len(keyMatch) < 2 {
		return "", sign.Fail("CLOUD189_LOGIN_FORM_CHANGED", "天翼云盘动态登录公钥获取失败", 502)
	}
	pubKey := html.UnescapeString(keyMatch[1])
	encUser, err := rsaEncryptHex(pubKey, username)
	if err != nil {
		return "", sign.Fail("CLOUD189_LOGIN_ENCRYPT_FAILED", "天翼云盘登录信息加密失败", 500)
	}
	encPass, err := rsaEncryptHex(pubKey, password)
	if err != nil {
		return "", sign.Fail("CLOUD189_LOGIN_ENCRYPT_FAILED", "天翼云盘登录信息加密失败", 500)
	}

	headers := c.authHeaders()
	headers["Referer"] = cloud189AuthURL
	headers["lt"] = sign.ValueString(conf["lt"])
	resp, err := c.http.PostForm(ctx, cloud189AuthURL+"/api/logbox/oauth2/loginSubmit.do", sign.RequestOptions{
		Form: url.Values{
			"appKey":       {"cloud"},
			"accountType":  {firstText(conf["accountType"], "02")},
			"userName":     {"{RSA}" + encUser},
			"password":     {"{RSA}" + encPass},
			"validateCode": {""},
			"captchaToken": {""},
			"returnUrl":    {sign.ValueString(conf["returnUrl"])},
			"mailSuffix":   {"@189.cn"},
			"paramId":      {sign.ValueString(conf["paramId"])},
		},
		Headers: headers,
	})
	if err != nil {
		return "", err
	}
	if err := assertCloud189Available(resp); err != nil {
		return "", err
	}
	result, hasResult := resp.JSON["result"]
	if resp.JSON == nil || !hasResult || result == nil || sign.ValueString(result) != "0" || sign.ValueString(resp.JSON["toUrl"]) == "" {
		message := firstText(resp.JSON["msg"], "登录失败")
		if strings.Contains(message, "验证码") || strings.Contains(message, "设备锁") || strings.Contains(message, "安全验证") {
			return "", sign.Fail("CLOUD189_INTERACTION_REQUIRED", "天翼云盘要求人工验证，请先在网页端完成验证或关闭设备锁", 409)
		}
		return "", sign.Fail("PLUGIN_CREDENTIAL_INVALID", "天翼云盘账号或密码不正确", 422)
	}
	return sign.ValueString(resp.JSON["toUrl"]), nil
}

func (c *cloud189Client) getLoginForm(ctx context.Context) (url.Values, error) {
	resp, err := c.http.Get(ctx, cloud189WebURL+"/api/portal/unifyLoginForPC.action", sign.RequestOptions{
		Query: url.Values{
			"appId":      {cloud189AppID},
			"clientType": {cloud189ClientType},
			"returnURL":  {cloud189ReturnURL},
			"timeStamp":  {strconv.FormatInt(nowMillis(), 10)},
		},
		Headers:        c.webHeaders(),
		FollowRedirect: true,
	})
	if err != nil {
		return nil, err
	}
	if err := assertCloud189Available(resp); err != nil {
		return nil, err
	}
	page := decodeGBK(resp.Body)
	captcha := cloud189CaptchaPattern.FindStringSubmatch(page)
	lt := cloud189LtPattern.FindStringSubmatch(page)
	param := cloud189ParamPattern.FindStringSubmatch(page)
	req := cloud189ReqPattern.FindStringSubmatch(page)
	if len(captcha) < 2 || len(lt) < 2 || len(param) < 2 || len(req) < 2 {
		return nil, sign.Fail("CLOUD189_LOGIN_FORM_CHANGED", "天翼云盘登录页面结构已经变化", 502)
	}
	c.creds["_lt"] = html.UnescapeString(lt[1])
	c.creds["_reqId"] = html.UnescapeString(req[1])
	return url.Values{"captchaToken": {html.UnescapeString(captcha[1])}, "paramId": {html.UnescapeString(param[1])}}, nil
}

func (c *cloud189Client) getSession(ctx context.Context, credential map[string]string, required bool) (map[string]any, error) {
	query := url.Values{
		"appId":      {cloud189AppID},
		"clientType": {"TELEPC"},
		"version":    {"6.2"},
		"channelId":  {"web_cloud.189.cn"},
		"rand":       {strconv.FormatInt(nowMillis(), 10)},
	}
	for k, v := range credential {
		query.Set(k, v)
	}
	resp, err := c.http.PostForm(ctx, cloud189APIURL+"/getSessionForPC.action", sign.RequestOptions{
		Query:      query,
		Headers:    c.apiHeaders(),
		NoRedirect: true,
	})
	if err != nil {
		return nil, err
	}
	if err := assertCloud189Available(resp); err != nil {
		return nil, err
	}
	resCode, hasResCode := resp.JSON["res_code"]
	valid := resp.JSON != nil && hasResCode && resCode != nil &&
		sign.ValueInt(resCode) == 0 &&
		sign.ValueString(resp.JSON["sessionKey"]) != "" &&
		sign.ValueString(resp.JSON["accessToken"]) != ""
	if !valid {
		if required {
			return nil, sign.Fail("CLOUD189_LOGIN_FAILED", "天翼云盘登录会话无效", 502)
		}
		return nil, nil
	}
	return resp.JSON, nil
}

func (c *cloud189Client) refreshToken(ctx context.Context, refreshToken string) (map[string]any, error) {
	resp, err := c.http.PostForm(ctx, cloud189AuthURL+"/api/oauth2/refreshToken.do", sign.RequestOptions{
		Form: url.Values{
			"clientId":     {cloud189AppID},
			"refreshToken": {refreshToken},
			"grantType":    {"refresh_token"},
			"format":       {"json"},
		},
		Headers:    c.authHeaders(),
		NoRedirect: true,
	})
	if err != nil {
		return nil, err
	}
	if err := assertCloud189Available(resp); err != nil {
		return nil, err
	}
	if resp.JSON == nil || sign.ValueString(resp.JSON["accessToken"]) == "" || sign.ValueString(resp.JSON["refreshToken"]) == "" {
		return nil, nil
	}
	expiresIn := 6 * 24 * 60 * 60
	if raw, ok := resp.JSON["expiresIn"]; ok && raw != nil {
		expiresIn = sign.ValueInt(raw)
		if expiresIn < 60 {
			expiresIn = 60
		}
	}
	return map[string]any{
		"access_token":  sign.ValueString(resp.JSON["accessToken"]),
		"refresh_token": sign.ValueString(resp.JSON["refreshToken"]),
		"expires_in":    expiresIn,
	}, nil
}

func (c *cloud189Client) rememberTokens(accessToken, refreshToken string, expiresIn int) {
	c.creds["access_token"] = accessToken
	c.creds["refresh_token"] = refreshToken
	if expiresIn < 60 {
		expiresIn = 60
	}
	c.creds["access_token_expires_at"] = int(time.Now().Unix()) + expiresIn
	c.creds["token_updated_at"] = timeNowISO()
	c.changed = true
}

func (c *cloud189Client) dailySign(ctx context.Context) (sign.Record, error) {
	session, err := c.authenticate(ctx)
	if err != nil {
		return sign.Record{}, err
	}
	resp, err := c.http.Get(ctx, cloud189WebURL+"/mkt/userSign.action", sign.RequestOptions{
		Query: url.Values{
			"rand":       {strconv.FormatInt(nowMillis(), 10)},
			"clientType": {"TELEANDROID"},
			"version":    {"9.0.6"},
			"model":      {"KB2000"},
			"sessionKey": {sign.ValueString(session["sessionKey"])},
		},
		Headers: c.webHeaders(),
	})
	if err != nil {
		return sign.Record{}, err
	}
	if err := assertCloud189Available(resp); err != nil {
		return sign.Record{}, err
	}
	if resp.JSON == nil {
		return sign.Record{}, sign.Fail("CLOUD189_RESPONSE_INVALID", "天翼云盘签到返回格式错误", 502)
	}
	if _, ok := resp.JSON["isSign"]; !ok {
		return sign.Record{}, sign.Fail("CLOUD189_RESPONSE_INVALID", "天翼云盘签到返回格式错误", 502)
	}
	already := sign.ValueBool(resp.JSON["isSign"])
	bonus := sign.ValueInt(resp.JSON["netdiskBonus"])
	if bonus < 0 {
		bonus = 0
	}
	status := "succeeded"
	message := "天翼云盘签到成功，获得 " + itoa(bonus) + " MB"
	if already {
		status = "already_done"
		message = "天翼云盘今日已签到，获得 " + itoa(bonus) + " MB"
	}
	return sign.Record{
		Key: "cloud189:daily_sign:" + dateToday(), Action: "daily_sign", Status: status,
		TargetType: "cloud_storage", TargetID: c.accountIdentifier(), TargetName: "天翼云盘",
		Code: "0", Message: message,
		Rewards: map[string]any{"storage_mb": bonus},
	}, nil
}

func (c *cloud189Client) authHeaders() map[string]string {
	return map[string]string{"User-Agent": cloud189UA, "Accept": "application/json;charset=UTF-8"}
}

func (c *cloud189Client) apiHeaders() map[string]string {
	return map[string]string{"User-Agent": cloud189UA, "Accept": "application/json;charset=UTF-8"}
}

func (c *cloud189Client) webHeaders() map[string]string {
	return map[string]string{
		"User-Agent": cloud189UA,
		"Referer":    cloud189WebURL + "/web/main/",
		"Accept":     "application/json;charset=UTF-8",
	}
}

func assertCloud189Available(resp *sign.Response) error {
	switch {
	case resp.Status == 429:
		return sign.Fail("CLOUD189_RATE_LIMITED", "天翼云盘请求过于频繁，请稍后再试", 429)
	case resp.Status == 0 || resp.Status >= 500:
		return sign.Fail("UPSTREAM_HTTP_ERROR", "天翼云盘服务暂时不可用", 502)
	}
	return nil
}

func decodeGBK(body []byte) string {
	if decoded, err := simplifiedchinese.GBK.NewDecoder().Bytes(body); err == nil {
		return string(decoded)
	}
	return string(body)
}
