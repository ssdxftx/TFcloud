package service

import (
	"crypto/subtle"
	"fmt"
	"log/slog"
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
	out := map[string]any{
		"installed":              installed,
		"can_install":            !installed,
		"install_token_required": !installed,
	}
	if !installed {
		var admins int
		if err := s.store.Read.Get(&admins, `SELECT COUNT(1) FROM TF_users WHERE role = 'admin'`); err == nil && admins > 0 {
			out["can_install"] = false
			out["install_token_required"] = false
		}
	}
	return out
}

// VerifyToken 供安装诊断接口在读取环境信息/执行写探针前校验安装令牌。
func (s *InstallService) VerifyToken(got string) error {
	return s.checkToken(got)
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
	releaseLock, err := s.acquireInstallLock()
	if err != nil {
		return nil, err
	}
	defer releaseLock()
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
	if len(in.Admin.Password) < 8 || len(in.Admin.Password) > 1024 {
		return nil, respond.NewError("VALIDATION_FAILED", "管理员密码长度必须为8到1024个字符", 422)
	}

	envPath := filepath.Join(s.cfg.DataDir, ".env")
	originalEnv, envReadErr := os.ReadFile(envPath)
	envExisted := envReadErr == nil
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
		"TRUSTED_PROXY_CIDRS":          strings.Join(s.cfg.TrustedProxyCIDRs, ","),
	}
	for key, value := range existingEnv {
		if _, ok := envLines[key]; !ok {
			envLines[key] = value
		}
	}
	installSucceeded := false
	defer func() {
		if installSucceeded {
			return
		}
		// 安装未完成时恢复原 .env，避免只写入新密钥却留下旧内存配置。
		var restoreErr error
		if envExisted {
			restoreErr = writeFileAtomic(envPath, originalEnv)
		} else if err := os.Remove(envPath); err != nil && !os.IsNotExist(err) {
			restoreErr = err
		}
		if restoreErr != nil {
			slog.Error("restore install env failed", slog.String("error", restoreErr.Error()))
		}
	}()
	if err := writeEnv(envPath, envLines); err != nil {
		slog.Error("write install env failed", slog.String("error", err.Error()))
		return nil, respond.Internal("写入配置文件失败")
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
	adminID, _ := res.LastInsertId()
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
	marker := fmt.Sprintf(`{"installed_at":%q,"site_url":%q,"admin":%q,"version":1}`,
		time.Now().Format(time.RFC3339), siteURL, username)
	if err := writeFileAtomic(s.cfg.InstalledMarker(), []byte(marker)); err != nil {
		// 数据库事务已经提交但安装标记写入失败：补偿删除本次创建的管理员和站点配置，
		// 让安装可以安全重试，避免留下“已有管理员但没有安装标记”的半安装状态。
		rollback, rbErr := s.store.Write.Beginx()
		if rbErr == nil {
			_, _ = rollback.Exec(`DELETE FROM TF_users WHERE id=? AND role='admin'`, adminID)
			_, _ = rollback.Exec(`DELETE FROM TF_settings WHERE setting_key IN ('site.base_url','site.registration_enabled')`)
			rbErr = rollback.Commit()
		}
		if rbErr != nil {
			slog.Error("rollback partial installation failed", slog.String("error", rbErr.Error()))
		}
		return nil, respond.Internal("写入安装标记失败，请检查数据目录权限")
	}
	// 只有标记写入成功后才切换内存中的安装状态；此前任何失败都由 defer 恢复 .env。
	s.cfg.ApplyInstall(appKey, fingerprintKey, sessionSecure, []string{origin})
	installSucceeded = true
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

func (s *InstallService) acquireInstallLock() (func(), error) {
	path := filepath.Join(s.cfg.DataDir, ".install.lock")
	for attempt := 0; attempt < 2; attempt++ {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_, _ = fmt.Fprintf(f, "pid=%d started=%s\n", os.Getpid(), time.Now().UTC().Format(time.RFC3339))
			_ = f.Close()
			return func() { _ = os.Remove(path) }, nil
		}
		if !os.IsExist(err) {
			return nil, respond.Internal("创建安装锁失败")
		}
		info, statErr := os.Stat(path)
		if statErr == nil && time.Since(info.ModTime()) > 10*time.Minute {
			_ = os.Remove(path)
			continue
		}
		break
	}
	return nil, respond.NewError("INSTALL_IN_PROGRESS", "另一个安装进程正在进行，请稍后重试", 409)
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
		b.WriteString(k)
		b.WriteString("=")
		b.WriteString(values[k])
		b.WriteString("\n")
	}
	return writeFileAtomic(path, []byte(b.String()))
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmpFile, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := tmpFile.Name()
	defer func() { _ = os.Remove(tmp) }()
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return nil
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
