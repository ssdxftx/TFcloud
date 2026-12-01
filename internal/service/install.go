package service

import (
	"crypto/subtle"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/joho/godotenv"

	"tfcloud/internal/config"
	"tfcloud/internal/database"
	"tfcloud/internal/httpapi/respond"
	"tfcloud/internal/secure"
)

type InstallService struct {
	store     *database.Store
	cfg       *config.Config
	settings  *SettingsService
	mu        sync.Mutex
	tokenOnce sync.Once
	token     string
	tokenErr  error
}

func NewInstall(store *database.Store, cfg *config.Config, settings *SettingsService) *InstallService {
	return &InstallService{store: store, cfg: cfg, settings: settings}
}

func (s *InstallService) Status() map[string]any {
	installed := s.cfg.IsInstalled()
	_, envErr := os.Stat(filepath.Join(s.cfg.DataDir, ".env"))
	_, markerErr := os.Stat(s.cfg.InstalledMarker())
	out := map[string]any{
		"installed":    installed,
		"lock_exists":  markerErr == nil,
		"env_exists":   envErr == nil,
		"can_install":  !installed,
		"restart_hint": "安装完成后无需重启，配置即时生效",
		"storage":      "sqlite",
	}
	out["install_token_required"] = !installed
	if !installed {
		var admins int
		if err := s.store.Read.Get(&admins, `SELECT COUNT(1) FROM TF_users WHERE role = 'admin'`); err == nil && admins > 0 {
			out["can_install"] = false
			out["inconsistent"] = true
			out["install_token_required"] = false
		}
	}
	return out
}

func (s *InstallService) Checks() map[string]any {
	var items []map[string]any
	add := func(key, label string, ok bool, detail string) {
		items = append(items, map[string]any{"key": key, "label": label, "ok": ok, "detail": detail})
	}

	add("go_runtime", "Go 运行时", true, runtime.Version())
	add("os", "操作系统", true, runtime.GOOS+"/"+runtime.GOARCH)

	dataWritable := dirWritable(s.cfg.DataDir)
	add("data_dir", "数据目录可写", dataWritable, "安装程序可以写入数据目录")

	dbOK := false
	if err := s.store.Write.Ping(); err == nil {
		var version string
		_ = s.store.Read.Get(&version, "SELECT sqlite_version()")
		dbOK = true
		add("sqlite", "SQLite 内嵌数据库", true, "SQLite "+version)
	} else {
		add("sqlite", "SQLite 内嵌数据库", false, "数据库连接失败")
	}

	freeMB := freeDiskMB(s.cfg.DataDir)
	add("disk", "磁盘空间", freeMB >= 200, fmt.Sprintf("可用 %d MB", freeMB))

	installed := s.cfg.IsInstalled()
	add("not_installed", "未重复安装", !installed, map[bool]string{true: "可以开始安装", false: "站点已完成安装"}[!installed])

	passed := dataWritable && dbOK && freeMB >= 200 && !installed
	return map[string]any{"passed": passed, "checks": items}
}

// TestStorage 对应原 /install/test-database：原先测 MySQL，现在测内嵌库可写与容量。
func (s *InstallService) TestStorage() map[string]any {
	var version string
	_ = s.store.Read.Get(&version, "SELECT sqlite_version()")
	probe := filepath.Join(s.cfg.DataDir, ".write_probe")
	if err := os.WriteFile(probe, []byte("ok"), 0o600); err != nil {
		return map[string]any{"ok": false, "message": "数据目录不可写，请检查挂载权限"}
	}
	_ = os.Remove(probe)
	return map[string]any{
		"ok":             true,
		"server_version": "SQLite " + version,
		"message":        fmt.Sprintf("内嵌数据库可读写，可用空间 %d MB", freeDiskMB(s.cfg.DataDir)),
		"mode":           "WAL",
	}
}

type InstallInput struct {
	SiteURL       string `json:"site_url"`
	SessionSecure bool   `json:"session_secure"`
	InstallToken  string `json:"install_token"`
	Admin         struct {
		Username    string `json:"username"`
		Password    string `json:"password"`
		DisplayName string `json:"display_name"`
	} `json:"admin"`
}

func (s *InstallService) Run(in InstallInput) (map[string]any, error) {
	// 单实例内串行安装，避免两个请求同时通过未安装检查后各自创建管理员。
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg.IsInstalled() {
		return nil, respond.NewError("ALREADY_INSTALLED", "站点已完成安装", 409)
	}
	if err := s.checkToken(in.InstallToken); err != nil {
		return nil, err
	}
	var admins int
	if err := s.store.Read.Get(&admins, `SELECT COUNT(1) FROM TF_users WHERE role = 'admin'`); err != nil {
		return nil, respond.Internal("检查安装状态失败")
	}
	if admins > 0 {
		return nil, respond.NewError("INSTALL_INCONSISTENT", "数据库里已有管理员，但安装标记缺失；请使用命令行恢复安装标记", 409)
	}
	siteURL, origin, scheme, err := normalizeSiteURL(in.SiteURL)
	if err != nil {
		return nil, err
	}
	username := strings.TrimSpace(in.Admin.Username)
	if len([]rune(username)) < 2 || len([]rune(username)) > 64 {
		return nil, respond.NewError("VALIDATION_FAILED", "管理员用户名长度必须为2到64个字符", 422)
	}
	if validEmail(username) {
		return nil, respond.NewError("VALIDATION_FAILED", "管理员用户名不能使用邮箱格式", 422)
	}
	if len(in.Admin.Password) < 8 || len(in.Admin.Password) > 1024 {
		return nil, respond.NewError("VALIDATION_FAILED", "管理员密码长度必须为8到1024个字符", 422)
	}

	envPath := filepath.Join(s.cfg.DataDir, ".env")
	existingEnv, _ := godotenv.Read(envPath)
	appKey := s.cfg.SecretKey()
	if appKey == "" {
		appKey = strings.TrimSpace(existingEnv["APP_KEY"])
	}
	if appKey == "" {
		appKey = "base64:" + base64Std(secure.RandomBytes(32))
	}
	fingerprintKey := s.cfg.FingerprintSecret()
	if fingerprintKey == "" {
		fingerprintKey = strings.TrimSpace(existingEnv["CREDENTIAL_FINGERPRINT_KEY"])
	}
	if fingerprintKey == "" {
		fingerprintKey = secure.RandomHex(32)
	}
	sessionSecure := in.SessionSecure || scheme == "https"

	envLines := map[string]string{
		"APP_ENV":                      "production",
		"APP_KEY":                      appKey,
		"CREDENTIAL_KEY_VERSION":       "1",
		"CREDENTIAL_FINGERPRINT_KEY":   fingerprintKey,
		"TF_DATA_DIR":                  s.cfg.DataDir,
		"SQLITE_PATH":                  s.cfg.Database,
		"HTTP_ADDR":                    s.cfg.HTTPAddr,
		"CORS_ALLOWED_ORIGINS":         origin,
		"SESSION_SECURE":               strconv.FormatBool(sessionSecure),
		"SIGN_WORKER_ENABLED":          "true",
		"SIGN_WORKER_COUNT":            strconv.Itoa(s.cfg.SignWorkerCount),
		"SIGN_SCHEDULER_ENABLED":       "true",
		"TIEBA_RETRY_WORKER_ENABLED":   "true",
		"MAIL_WORKER_ENABLED":          "true",
		"MAINTENANCE_ENABLED":          "true",
		"BILIBILI_LIVE_WORKER_ENABLED": "true",
		"TASK_LOCK_TIMEOUT_SECONDS":    "7200",
		"UPDATE_VERSION_URL":           s.cfg.UpdateVersionURL,
		"UPDATE_PAGE_URL":              s.cfg.UpdatePageURL,
	}
	for key, value := range existingEnv {
		if _, ok := envLines[key]; !ok {
			envLines[key] = value
		}
	}
	if err := writeEnv(envPath, envLines); err != nil {
		return nil, respond.Internal("写入配置文件失败：" + err.Error())
	}

	hash, err := secure.HashPassword(in.Admin.Password)
	if err != nil {
		return nil, respond.Internal("密码加密失败")
	}
	now := database.Now()
	displayName := strings.TrimSpace(in.Admin.DisplayName)
	if displayName == "" {
		displayName = username
	}
	tx, err := s.store.Write.Beginx()
	if err != nil {
		return nil, respond.Internal("初始化数据库失败")
	}
	defer func() { _ = tx.Rollback() }()

	normalized := NormalizeIdentity(username)
	res, err := tx.Exec(`INSERT INTO TF_users
		(username, username_norm, password_hash, display_name, role, status, daily_sign_email, push_channel,
		 password_migrated_at, created_at, updated_at)
		SELECT ?,?,?,?, 'admin', 'active', 0, 'none', ?,?,?
		WHERE NOT EXISTS (SELECT 1 FROM TF_users WHERE role = 'admin')`,
		username, normalized, hash, displayName, now, now, now)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, respond.NewError("USER_FIELD_DUPLICATE", "管理员用户名已存在", 409)
		}
		return nil, respond.Internal("创建管理员失败")
	}
	if affected, _ := res.RowsAffected(); affected != 1 {
		return nil, respond.NewError("INSTALL_INCONSISTENT", "数据库里已有管理员，无法重复安装", 409)
	}
	siteSettings := map[string]any{
		"base_url":             siteURL,
		"registration_enabled": false,
	}
	for key, value := range siteSettings {
		buf, _ := marshalNoEscape(value)
		if _, err := tx.Exec(`INSERT INTO TF_settings(setting_key, setting_value, is_secret, updated_at)
			VALUES(?,?,0,?) ON CONFLICT(setting_key) DO UPDATE SET setting_value=excluded.setting_value,
			updated_at=excluded.updated_at`, "site."+key, buf, now); err != nil {
			return nil, respond.Internal("写入站点配置失败")
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, respond.Internal("初始化数据库失败")
	}
	s.settings.InvalidateAll()
	s.cfg.ApplyInstall(appKey, fingerprintKey, sessionSecure, []string{origin})

	marker := fmt.Sprintf(`{"installed_at":%q,"site_url":%q,"admin":%q,"version":1}`,
		time.Now().Format(time.RFC3339), siteURL, username)
	if err := os.WriteFile(s.cfg.InstalledMarker(), []byte(marker), 0o600); err != nil {
		return nil, respond.Internal("写入安装标记失败，请检查数据目录权限")
	}
	_ = os.Remove(s.tokenPath())

	return map[string]any{
		"installed":      true,
		"admin_username": username,
		"site_url":       siteURL,
		"server_resources": map[string]any{
			"cpu_cores": runtime.NumCPU(),
			"memory_mb": totalMemoryMB(),
		},
		"process_counts": map[string]any{
			"webman":      1,
			"sign_worker": s.cfg.SignWorkerCount,
		},
		"restart_required": false,
		"message":          "安装完成，站点已就绪",
	}, nil
}

func (s *InstallService) tokenPath() string {
	return filepath.Join(s.cfg.DataDir, "install.token")
}

// Token 返回安装令牌。环境变量优先；未配置时在数据目录生成一次性令牌文件。
// 安装完成后令牌文件会被删除，站点重启也不会重新生成。
func (s *InstallService) Token() (string, error) {
	s.tokenOnce.Do(func() {
		if v := strings.TrimSpace(s.cfg.InstallToken); v != "" {
			s.token = v
			return
		}
		if data, err := os.ReadFile(s.tokenPath()); err == nil {
			if v := strings.TrimSpace(string(data)); v != "" {
				s.token = v
				return
			}
		}
		token := secure.RandomHex(16)
		if err := os.WriteFile(s.tokenPath(), []byte(token+"\n"), 0o600); err != nil {
			s.tokenErr = fmt.Errorf("生成安装令牌失败: %w", err)
			return
		}
		s.token = token
	})
	return s.token, s.tokenErr
}

func (s *InstallService) checkToken(got string) error {
	expected, err := s.Token()
	if err != nil {
		return respond.Internal("安装令牌不可用")
	}
	if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(got)), []byte(expected)) != 1 {
		return respond.NewError("INSTALL_TOKEN_INVALID", "安装令牌不正确", 403)
	}
	return nil
}

// normalizeSiteURL 校验安装时填写的站点地址，并返回用于配置的 origin。
// 站点地址会写入 .env，必须拒绝换行/控制字符，避免注入额外环境变量。
func normalizeSiteURL(raw string) (siteURL, origin, scheme string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", "", respond.NewError("VALIDATION_FAILED", "请填写站点地址", 422)
	}
	if strings.ContainsAny(raw, " \t\r\n\x00") {
		return "", "", "", respond.NewError("VALIDATION_FAILED", "站点地址包含非法字符", 422)
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	parsed, parseErr := url.Parse(raw)
	if parseErr != nil || parsed.Host == "" || parsed.Hostname() == "" ||
		(parsed.Scheme != "http" && parsed.Scheme != "https") ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", "", "", respond.NewError("VALIDATION_FAILED", "站点地址必须是有效的 http(s) 地址", 422)
	}
	parsed.Path = strings.TrimRight(parsed.Path, "/")
	siteURL = parsed.String()
	origin = parsed.Scheme + "://" + parsed.Host
	return siteURL, origin, parsed.Scheme, nil
}

func dirWritable(dir string) bool {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return false
	}
	probe := filepath.Join(dir, ".probe")
	if err := os.WriteFile(probe, []byte("ok"), 0o600); err != nil {
		return false
	}
	_ = os.Remove(probe)
	return true
}

// encodeEnvValue 按 dotenv 规则编码，避免空格、#、引号或 $ 破坏 .env。
// 简单值保持原样，便于人工阅读和兼容旧文件。
func encodeEnvValue(value string) (string, error) {
	if value == "" {
		return `""`, nil
	}
	// godotenv 会把引号前的反斜杠当作转义，导致以反斜杠结尾的值无法正确闭合。
	if strings.HasSuffix(value, `\`) {
		return "", fmt.Errorf("环境变量值不能以反斜杠结尾")
	}
	if strings.TrimSpace(value) == value && !strings.ContainsAny(value, " \t\r\n\"'#$\\") {
		return value, nil
	}
	if !strings.Contains(value, "'") {
		return "'" + value + "'", nil
	}
	// godotenv 对“双引号包裹且以转义双引号结尾”的值有解析缺陷，直接拒绝。
	if strings.HasSuffix(value, `"`) {
		return "", fmt.Errorf("环境变量值无法安全写入 .env")
	}
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `"`, `\"`)
	value = strings.ReplaceAll(value, `$`, `\$`)
	return `"` + value + `"`, nil
}

func writeEnv(path string, values map[string]string) error {
	var b strings.Builder
	b.WriteString("# 由安装向导生成，请勿泄露\n")
	keys := make([]string, 0, len(values))
	for k, v := range values {
		if strings.ContainsAny(k, "\r\n\x00") || strings.ContainsAny(v, "\r\n\x00") {
			return fmt.Errorf("环境变量 %s 包含非法字符", k)
		}
		keys = append(keys, k)
	}
	// 稳定输出，便于 diff
	for i := 0; i < len(keys); i++ {
		for j := i + 1; j < len(keys); j++ {
			if keys[j] < keys[i] {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}
	for _, k := range keys {
		encoded, err := encodeEnvValue(values[k])
		if err != nil {
			return fmt.Errorf("环境变量 %s 编码失败: %w", k, err)
		}
		b.WriteString(k)
		b.WriteString("=")
		b.WriteString(encoded)
		b.WriteString("\n")
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func freeDiskMB(dir string) uint64 {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(dir, &stat); err != nil {
		return 0
	}
	return stat.Bavail * uint64(stat.Bsize) / 1024 / 1024
}

func totalMemoryMB() int {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if kb, err := strconv.Atoi(fields[1]); err == nil {
					return kb / 1024
				}
			}
		}
	}
	return 0
}
