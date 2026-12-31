package service

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jmoiron/sqlx"

	"tfcloud/internal/config"
	"tfcloud/internal/database"
	"tfcloud/internal/httpapi/respond"
	"tfcloud/internal/model"
	"tfcloud/internal/secure"
	"tfcloud/internal/sign"
)

const (
	QueueDefault      = "default"
	QueueTiebaRetry   = "tieba_retry"
	QueueBilibiliLive = "bilibili_live"
	MaxAttempts       = 24
	MaxTiebaAttempts  = 24
)

type TaskService struct {
	store    *database.Store
	cfg      *config.Config
	settings *SettingsService
	accounts *AccountService
	registry *sign.Registry
	audit    *AuditService
	mail     *MailService
	logger   *slog.Logger

	runMu      sync.Mutex
	runCancels map[int64]*runCancel
}

type runCancel struct {
	cancel context.CancelFunc
}

func NewTask(store *database.Store, cfg *config.Config, settings *SettingsService, accounts *AccountService,
	registry *sign.Registry, audit *AuditService, mail *MailService, logger *slog.Logger) *TaskService {
	return &TaskService{store: store, cfg: cfg, settings: settings, accounts: accounts,
		registry: registry, audit: audit, mail: mail, logger: logger,
		runCancels: make(map[int64]*runCancel)}
}

// ---------- 创建 ----------

func (s *TaskService) Create(userID, accountID int64, action, triggerType, scheduleDate, requestID string) (map[string]any, error) {
	acc, err := s.accounts.findOwned(userID, accountID)
	if err != nil {
		return nil, err
	}
	if acc.Status != "active" {
		return nil, respond.NewError("PLUGIN_ACCOUNT_DISABLED", "插件账号未启用", 409)
	}
	plugin, err := s.registry.Get(acc.PluginCode)
	if err != nil {
		return nil, toAPIError(err)
	}
	if !contains(plugin.SupportedActions(), action) {
		return nil, respond.NewError("PLUGIN_ACTION_UNSUPPORTED", "插件不支持该动作", 422)
	}

	// 贴吧补签链路：同一账号存在未结束任务时直接复用，避免并行重试链。
	if acc.PluginCode == "tieba" {
		var active model.SignTask
		err := s.store.Read.Get(&active, `SELECT * FROM TF_sign_tasks
			WHERE account_id=? AND plugin_code='tieba' AND action=? AND status IN ('pending','retrying','running')
			ORDER BY id DESC LIMIT 1`, accountID, action)
		if err == nil {
			out := s.present(&active)
			out["duplicated"] = true
			return out, nil
		}
	}

	if scheduleDate == "" {
		scheduleDate = time.Now().Format("2006-01-02")
	}
	idempotency := secure.SHA256Hex(acc.PluginCode + ":" + strconv.FormatInt(accountID, 10) + ":" + action + ":" + scheduleDate)
	var existing model.SignTask
	if err := s.store.Read.Get(&existing, `SELECT * FROM TF_sign_tasks WHERE idempotency_key = ?`, idempotency); err == nil {
		out := s.present(&existing)
		out["duplicated"] = true
		return out, nil
	}

	queue := QueueDefault
	if acc.PluginCode == "bilibili" && action == "live_fans_medal" {
		queue = QueueBilibiliLive
	}
	priority := 0
	if triggerType == "manual" {
		priority = 10
	}
	now := database.Now()
	taskNo := secure.RandomHex(16)
	snapshot := mustJSON(map[string]any{
		"external_user_id": acc.ExternalUserID,
		"display_name":     acc.DisplayName,
		"plugin_version":   plugin.Metadata().Version,
	})
	_, err = s.store.Write.Exec(`INSERT INTO TF_sign_tasks
		(task_no, request_id, user_id, account_id, plugin_code, queue_name, action, trigger_type,
		 idempotency_key, schedule_date, status, priority, attempts, max_attempts,
		 available_at, account_snapshot_json, created_at, updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?, 'pending', ?,0,?,?,?,?,?)`,
		taskNo, nullableString(requestID), userID, accountID, acc.PluginCode, queue, action, triggerType,
		idempotency, scheduleDate, priority, MaxAttempts, now, snapshot, now, now)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			var dup model.SignTask
			if err := s.store.Read.Get(&dup, `SELECT * FROM TF_sign_tasks WHERE idempotency_key = ?`, idempotency); err == nil {
				out := s.present(&dup)
				out["duplicated"] = true
				return out, nil
			}
		}
		return nil, respond.Internal("创建签到任务失败")
	}
	var task model.SignTask
	if err := s.store.Read.Get(&task, `SELECT * FROM TF_sign_tasks WHERE task_no = ?`, taskNo); err != nil {
		return nil, respond.Internal("创建签到任务失败")
	}
	out := s.present(&task)
	out["duplicated"] = false
	return out, nil
}

// ---------- 查询 ----------

func (s *TaskService) List(userID int64, filters map[string]any) (map[string]any, error) {
	page := clampInt(asInt(filters["page"]), 1, 100000)
	if page < 1 {
		page = 1
	}
	perPage := asInt(filters["per_page"])
	if perPage == 0 {
		perPage = asInt(filters["limit"])
	}
	if perPage <= 0 {
		perPage = 20
	}
	perPage = clampInt(perPage, 1, 100)
	offset := (page - 1) * perPage

	where := []string{"user_id = ?"}
	args := []any{userID}
	if code := strings.TrimSpace(str(filters["plugin_code"])); code != "" {
		where = append(where, "plugin_code = ?")
		args = append(args, code)
	}
	switch status := strings.TrimSpace(str(filters["status"])); status {
	case "":
	case "completed":
		where = append(where, "status IN ('succeeded','partial')")
	default:
		where = append(where, "status = ?")
		args = append(args, status)
	}
	clause := strings.Join(where, " AND ")
	var total int
	_ = s.store.Read.Get(&total, `SELECT COUNT(1) FROM TF_sign_tasks WHERE `+clause, args...)
	rows := []model.SignTask{}
	if err := s.store.Read.Select(&rows, `SELECT * FROM TF_sign_tasks WHERE `+clause+` ORDER BY id DESC LIMIT ? OFFSET ?`,
		append(args, perPage, offset)...); err != nil {
		return nil, err
	}
	items := make([]map[string]any, 0, len(rows))
	for i := range rows {
		items = append(items, s.present(&rows[i]))
	}
	return pageResult(items, total, page, perPage, offset), nil
}

func (s *TaskService) Show(userID int64, taskNo string) (map[string]any, error) {
	task, err := s.findOwned(userID, taskNo)
	if err != nil {
		return nil, err
	}
	return s.present(task), nil
}

func (s *TaskService) Calendar(userID int64, month string) (map[string]any, error) {
	if !scheduleMonthPattern.MatchString(month) {
		return nil, respond.NewError("VALIDATION_FAILED", "月份格式必须为 YYYY-MM", 422)
	}
	start, _ := time.ParseInLocation("2006-01", month, time.Local)
	end := start.AddDate(0, 1, -1).Format("2006-01-02")
	type row struct {
		ScheduleDate string `db:"schedule_date"`
		Status       string `db:"status"`
		Total        int    `db:"total"`
	}
	rows := []row{}
	if err := s.store.Read.Select(&rows, `SELECT schedule_date, status, COUNT(*) AS total
		FROM TF_sign_tasks WHERE user_id=? AND schedule_date IS NOT NULL AND schedule_date BETWEEN ? AND ?
		GROUP BY schedule_date, status ORDER BY schedule_date`, userID, month+"-01", end); err != nil {
		return nil, err
	}
	days := map[string]map[string]any{}
	order := []string{}
	for _, r := range rows {
		day, ok := days[r.ScheduleDate]
		if !ok {
			day = map[string]any{"date": r.ScheduleDate, "total": 0, "completed": 0, "failed": 0, "pending": 0, "cancelled": 0}
			days[r.ScheduleDate] = day
			order = append(order, r.ScheduleDate)
		}
		day["total"] = day["total"].(int) + r.Total
		switch r.Status {
		case "succeeded", "partial":
			day["completed"] = day["completed"].(int) + r.Total
		case "failed":
			day["failed"] = day["failed"].(int) + r.Total
		case "cancelled":
			day["cancelled"] = day["cancelled"].(int) + r.Total
		default:
			day["pending"] = day["pending"].(int) + r.Total
		}
	}
	out := make([]map[string]any, 0, len(order))
	for _, d := range order {
		out = append(out, days[d])
	}
	return map[string]any{"month": month, "days": out}, nil
}

func (s *TaskService) Runs(userID int64, taskNo string, filters map[string]any) (map[string]any, error) {
	task, err := s.findOwned(userID, taskNo)
	if err != nil {
		return nil, err
	}
	page, perPage, offset := paginate(filters, 20)
	var total int
	_ = s.store.Read.Get(&total, `SELECT COUNT(1) FROM TF_sign_runs WHERE task_id = ?`, task.ID)
	items, err := s.store.Maps(`SELECT * FROM TF_sign_runs WHERE task_id = ?
		ORDER BY attempt_no DESC LIMIT ? OFFSET ?`, task.ID, perPage, offset)
	if err != nil {
		return nil, err
	}
	for _, item := range items {
		if v, ok := item["summary_json"]; ok {
			item["summary_json"] = parseJSONText(v)
		}
	}
	return pageResult(items, total, page, perPage, offset), nil
}

func (s *TaskService) Records(userID int64, taskNo string, filters map[string]any) (map[string]any, error) {
	task, err := s.findOwned(userID, taskNo)
	if err != nil {
		return nil, err
	}
	page := asInt(filters["page"])
	if page < 1 {
		page = 1
	}
	perPage := asInt(filters["per_page"])
	if perPage == 0 {
		perPage = asInt(filters["limit"])
	}
	if perPage <= 0 {
		perPage = 20
	}
	perPage = clampInt(perPage, 1, 500)
	offset := (page - 1) * perPage

	where := []string{"task_id = ?"}
	args := []any{task.ID}
	if status := strings.TrimSpace(str(filters["status"])); contains([]string{"running", "succeeded", "already_done", "skipped", "failed"}, status) {
		where = append(where, "status = ?")
		args = append(args, status)
	}
	if action := strings.TrimSpace(str(filters["action"])); action != "" && len([]rune(action)) <= 64 {
		where = append(where, "action = ?")
		args = append(args, action)
	}
	if attempt := asInt(filters["attempt_no"]); attempt > 0 {
		var runID int64
		_ = s.store.Read.Get(&runID, `SELECT id FROM TF_sign_runs WHERE task_id=? AND attempt_no=?`, task.ID, attempt)
		if runID == 0 {
			runID = -1
		}
		where = append(where, "run_id = ?")
		args = append(args, runID)
	}
	if keyword := strings.TrimSpace(str(filters["keyword"])); keyword != "" {
		like := "%" + escapeLike(truncate(keyword, 100)) + "%"
		where = append(where, "(target_name LIKE ? ESCAPE '\\' OR target_id LIKE ? ESCAPE '\\' OR message LIKE ? ESCAPE '\\' OR result_code LIKE ? ESCAPE '\\')")
		args = append(args, like, like, like, like)
	}
	clause := strings.Join(where, " AND ")
	var total int
	_ = s.store.Read.Get(&total, `SELECT COUNT(1) FROM TF_sign_records WHERE `+clause, args...)
	items, err := s.store.Maps(`SELECT * FROM TF_sign_records WHERE `+clause+
		` ORDER BY sequence_no, id LIMIT ? OFFSET ?`, append(args, perPage, offset)...)
	if err != nil {
		return nil, err
	}
	for _, item := range items {
		for _, field := range []string{"reward_json", "metrics_json", "safe_result_json"} {
			if v, ok := item[field]; ok {
				item[field] = parseJSONTextDefault(v)
			}
		}
	}
	return pageResult(items, total, page, perPage, offset), nil
}

func (s *TaskService) Retry(userID int64, taskNo string) (map[string]any, error) {
	task, err := s.findOwned(userID, taskNo)
	if err != nil {
		return nil, err
	}
	if !contains([]string{"failed", "partial", "cancelled"}, task.Status) {
		return nil, respond.NewError("TASK_NOT_RETRYABLE", "当前任务状态不能重试", 409)
	}
	if task.Attempts >= task.MaxAttempts {
		return nil, respond.NewError("TASK_RETRY_EXHAUSTED", "任务重试次数已经用完", 409)
	}
	now := database.Now()
	res, err := s.store.Write.Exec(`UPDATE TF_sign_tasks SET status='pending', available_at=?, locked_at=NULL,
		locked_by=NULL, finished_at=NULL,
		last_error_code=CASE WHEN plugin_code='tieba' THEN last_error_code ELSE NULL END,
		last_error_message=CASE WHEN plugin_code='tieba' THEN last_error_message ELSE NULL END,
		updated_at=? WHERE id=? AND status IN ('failed','partial','cancelled')`, now, now, task.ID)
	if err != nil {
		return nil, err
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return nil, respond.NewError("TASK_NOT_RETRYABLE", "任务状态已变化，无法重试", 409)
	}
	return s.Show(userID, taskNo)
}

func (s *TaskService) Cancel(userID int64, taskNo string) (map[string]any, error) {
	task, err := s.findOwned(userID, taskNo)
	if err != nil {
		return nil, err
	}
	if !contains([]string{"pending", "retrying", "running"}, task.Status) {
		return nil, respond.NewError("TASK_NOT_CANCELLABLE", "当前任务状态不能取消", 409)
	}
	now := database.Now()
	tx, err := s.store.Write.Beginx()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.Exec(`UPDATE TF_sign_tasks SET status='cancelled', finished_at=?, locked_at=NULL, locked_by=NULL, updated_at=?
		WHERE id=? AND status IN ('pending','retrying','running')`, now, now, task.ID)
	if err != nil {
		return nil, err
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return nil, respond.NewError("TASK_NOT_CANCELLABLE", "任务状态已变化，无法取消", 409)
	}
	if _, err := tx.Exec(`UPDATE TF_sign_runs SET status='cancelled', failed_count=MAX(failed_count,1),
		error_code='TASK_CANCELLED', error_message='任务已取消',
		finished_at=COALESCE(finished_at, ?) WHERE task_id=? AND status='running'`, now, task.ID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	s.cancelRun(task.ID)
	return s.Show(userID, taskNo)
}

// FullRerun 管理员完整重跑：新建任务，保留原任务与记录。
func (s *TaskService) FullRerun(userID int64, taskNo string) (map[string]any, error) {
	source, err := s.findOwned(userID, taskNo)
	if err != nil {
		return nil, err
	}
	if contains([]string{"pending", "retrying", "running"}, source.Status) {
		return nil, respond.NewError("TASK_STILL_ACTIVE", "任务仍在执行或等待中，不能完整重跑", 409)
	}
	acc, err := s.accounts.findOwned(userID, source.AccountID)
	if err != nil {
		return nil, err
	}
	if acc.Status != "active" {
		return nil, respond.NewError("PLUGIN_ACCOUNT_DISABLED", "插件账号未启用，不能重新执行", 409)
	}
	plugin, err := s.registry.Get(source.PluginCode)
	if err != nil {
		return nil, toAPIError(err)
	}
	if !contains(plugin.SupportedActions(), source.Action) {
		return nil, respond.NewError("PLUGIN_ACTION_UNSUPPORTED", "插件已不再支持该任务动作", 422)
	}
	now := database.Now()
	newNo := secure.RandomHex(16)
	queue := QueueDefault
	if source.PluginCode == "bilibili" && source.Action == "live_fans_medal" {
		queue = QueueBilibiliLive
	}
	snapshot := mustJSON(map[string]any{
		"external_user_id":        acc.ExternalUserID,
		"display_name":            acc.DisplayName,
		"plugin_version":          plugin.Metadata().Version,
		"rerun_of":                source.TaskNo,
		"refresh_followed_forums": source.PluginCode == "tieba",
	})
	_, err = s.store.Write.Exec(`INSERT INTO TF_sign_tasks
		(task_no, user_id, account_id, plugin_code, queue_name, action, trigger_type, idempotency_key,
		 schedule_date, status, priority, attempts, max_attempts, available_at, account_snapshot_json, created_at, updated_at)
		VALUES(?,?,?,?,?,?, 'admin_rerun', ?,?, 'pending', 10, 0, ?, ?, ?, ?, ?)`,
		newNo, userID, source.AccountID, source.PluginCode, queue, source.Action,
		secure.SHA256Hex(source.TaskNo+":admin_rerun:"+newNo), time.Now().Format("2006-01-02"),
		MaxAttempts, now, snapshot, now, now)
	if err != nil {
		return nil, respond.Internal("创建重跑任务失败")
	}
	var task model.SignTask
	if err := s.store.Read.Get(&task, `SELECT * FROM TF_sign_tasks WHERE task_no = ?`, newNo); err != nil {
		return nil, respond.Internal("创建重跑任务失败")
	}
	out := s.present(&task)
	out["source_task_no"] = source.TaskNo
	return out, nil
}

// ---------- 调度 ----------

// DispatchDue 扫描到期账号并按日创建任务。
func (s *TaskService) DispatchDue(limit int) int {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows := []model.PluginAccount{}
	err := s.store.Read.Select(&rows, `SELECT a.* FROM TF_plugin_accounts a
		JOIN TF_users u ON u.id = a.user_id
		WHERE a.status = 'active' AND a.deleted_at IS NULL
		  AND u.status = 'active'
		  AND a.next_run_at IS NOT NULL AND a.next_run_at <= ?
		ORDER BY a.next_run_at, a.id LIMIT ?`, database.Now(), limit)
	if err != nil {
		s.logger.Error("dispatch query failed", slog.String("error", err.Error()))
		return 0
	}
	dispatched := 0
	for i := range rows {
		acc := &rows[i]
		if s.dispatchAccount(acc) {
			dispatched++
		}
	}
	return dispatched
}

func (s *TaskService) dispatchAccount(acc *model.PluginAccount) bool {
	plugin, err := s.registry.Get(acc.PluginCode)
	if err != nil {
		_, _ = s.store.Write.Exec(`UPDATE TF_plugin_accounts SET next_run_at=NULL, updated_at=? WHERE id=?`,
			database.Now(), acc.ID)
		return false
	}
	settings := normalizeLegacySettings(unmarshalMap(acc.SettingsJSON), acc.NextRunAt)
	seed := acc.PluginCode + ":" + strconv.FormatInt(acc.UserID, 10) + ":" + strconv.FormatInt(acc.ID, 10)
	nextRun := nextSchedule(settings, seed)

	action := strings.TrimSpace(str(settings["scheduled_action"]))
	if action == "" {
		actions := plugin.SupportedActions()
		if len(actions) > 0 {
			action = actions[0]
		}
	}
	var actions []string
	if action != "" && action != "live_fans_medal" {
		actions = append(actions, action)
	}
	if acc.PluginCode == "bilibili" && truthy(settings["live_fans_medal_enabled"]) {
		actions = append(actions, "live_fans_medal")
	}
	actions = unique(actions)

	allCreated := true
	for _, act := range actions {
		if _, err := s.Create(acc.UserID, acc.ID, act, "schedule", time.Now().Format("2006-01-02"), ""); err != nil {
			allCreated = false
			s.logger.Warn("schedule task create failed",
				slog.Int64("account", acc.ID), slog.String("action", act), slog.String("error", err.Error()))
		}
	}
	// 创建失败时保留 next_run_at，让调度器下一轮重试，避免一次瞬时错误跳过当天。
	if allCreated {
		_, err = s.store.Write.Exec(`UPDATE TF_plugin_accounts SET next_run_at=?, updated_at=? WHERE id=?`,
			nullableString(nextRun), database.Now(), acc.ID)
		if err != nil {
			s.logger.Error("update next_run_at failed", slog.Int64("account", acc.ID), slog.String("error", err.Error()))
		}
	}
	return allCreated && len(actions) > 0
}

// RequeueFailedToday 把当天贴吧因上游请求失败结束的任务放回补签队列；
// 只补失败贴吧，不重新扫全量关注。由独立循环每 30 秒调用一次。
func (s *TaskService) RequeueFailedToday(limit int) int {
	if limit <= 0 {
		limit = 200
	}
	if limit > 500 {
		limit = 500
	}
	rows := []model.SignTask{}
	if err := s.store.Read.Select(&rows, `SELECT t.* FROM TF_sign_tasks t
		JOIN TF_plugin_accounts a ON a.id=t.account_id
		WHERE t.plugin_code='tieba' AND t.schedule_date=?
		  AND t.status IN ('failed','partial')
		  AND t.attempts < t.max_attempts
		  AND a.status = 'active' AND a.deleted_at IS NULL
		ORDER BY t.id LIMIT ?`, time.Now().Format("2006-01-02"), limit); err != nil {
		return 0
	}
	n := 0
	for i := range rows {
		task := &rows[i]
		var latestRunID int64
		_ = s.store.Read.Get(&latestRunID, `SELECT COALESCE(MAX(id),0) FROM TF_sign_runs WHERE task_id=?`, task.ID)
		ids := []string{}
		if latestRunID > 0 {
			_ = s.store.Read.Select(&ids, `SELECT DISTINCT target_id FROM TF_sign_records
				WHERE run_id=? AND status='failed' AND result_code='UPSTREAM_REQUEST_FAILED' AND target_id IS NOT NULL`,
				latestRunID)
		}
		wholeRunFailed := task.LastErrorCode != nil && *task.LastErrorCode == "UPSTREAM_REQUEST_FAILED"
		if !wholeRunFailed && len(ids) == 0 {
			continue
		}
		summary := unmarshalMap(task.SummaryJSON)
		if len(ids) > 0 {
			summary["request_failed_forum_ids"] = ids
			summary["request_failed_date"] = time.Now().Format("2006-01-02")
		}
		now := database.Now()
		availableAt := database.Ts(time.Now().Add(time.Duration(retryDelaySeconds(task.Attempts)) * time.Second))
		maxAttempts := extendedAttemptLimit(task.Attempts, task.MaxAttempts)
		res, err := s.store.Write.Exec(`UPDATE TF_sign_tasks SET status='retrying', max_attempts=?,
			summary_json=?, last_error_code='UPSTREAM_REQUEST_FAILED',
			last_error_message='第三方平台请求失败，已进入贴吧自动补签队列',
			available_at=?, finished_at=NULL, locked_at=NULL, locked_by=NULL, updated_at=?
			WHERE id=? AND status IN ('failed','partial')`,
			maxAttempts, mustJSON(summary), availableAt, now, task.ID)
		if err != nil {
			continue
		}
		if affected, _ := res.RowsAffected(); affected == 1 {
			n++
		}
	}
	return n
}

// RequeueFailedEvening 复刻上游 SignSchedulerService::requeueFailedToday：
// 每天 20 点后，对当天普通重试已经耗尽且非凭据问题的失败任务追加 3 次机会。
// 用 max_attempts=MaxAttempts 作为“尚未追加过”的判据，保证每个任务只补一次。
func (s *TaskService) RequeueFailedEvening(limit int) int {
	if time.Now().Hour() < 20 {
		return 0
	}
	if limit <= 0 {
		limit = 200
	}
	if limit > 500 {
		limit = 500
	}
	rows := []struct {
		ID       int64 `db:"id"`
		Attempts int   `db:"attempts"`
	}{}
	if err := s.store.Read.Select(&rows, `SELECT t.id, t.attempts FROM TF_sign_tasks t
		JOIN TF_plugin_accounts a ON a.id=t.account_id
		WHERE t.schedule_date=? AND t.status='failed' AND t.plugin_code<>'tieba'
		  AND t.max_attempts=? AND t.attempts>=t.max_attempts
		  AND (t.last_error_code IS NULL OR t.last_error_code NOT IN ('PLUGIN_CREDENTIAL_EXPIRED','PLUGIN_CREDENTIAL_INVALID'))
		  AND a.status = 'active' AND a.deleted_at IS NULL
		ORDER BY t.id LIMIT ?`, time.Now().Format("2006-01-02"), MaxAttempts, limit); err != nil {
		return 0
	}
	n := 0
	for _, row := range rows {
		now := database.Now()
		res, err := s.store.Write.Exec(`UPDATE TF_sign_tasks SET status='pending', max_attempts=?,
			available_at=?, finished_at=NULL, locked_at=NULL, locked_by=NULL, updated_at=?
			WHERE id=? AND status='failed'`, row.Attempts+3, now, now, row.ID)
		if err != nil {
			continue
		}
		if affected, _ := res.RowsAffected(); affected == 1 {
			n++
		}
	}
	return n
}

// ---------- 执行 ----------

// Claim 以单条原子语句领取任务，消除 PHP 版「先查后改」的竞态。
func (s *TaskService) Claim(workerID, queue string) (*model.SignTask, bool) {
	now := database.Now()
	var id int64
	var err error
	if queue == QueueTiebaRetry {
		err = s.store.Write.Get(&id, `UPDATE TF_sign_tasks SET status='running', attempts=attempts+1,
			locked_at=?, locked_by=?, started_at=COALESCE(started_at, ?), updated_at=?
			WHERE id = (SELECT id FROM TF_sign_tasks
				WHERE status='retrying' AND plugin_code='tieba' AND last_error_code='UPSTREAM_REQUEST_FAILED'
				  AND attempts < max_attempts
				  AND (available_at IS NULL OR available_at <= ?)
				ORDER BY priority DESC, id LIMIT 1)
			RETURNING id`, now, workerID, now, now, now)
	} else {
		if queue == "" {
			queue = QueueDefault
		}
		if queue != QueueDefault && queue != QueueBilibiliLive {
			return nil, false
		}
		accountGuard := ""
		args := []any{now, workerID, now, now, queue, now}
		if queue == QueueBilibiliLive {
			// 先清掉过期/悬挂会话，再阻止同账号其它直播任务并发领取。
			cutoff := database.Ts(time.Now().Add(-liveRecoverFallback))
			_, _ = s.store.Write.Exec(`UPDATE TF_bilibili_live_sessions SET status='expired', finished_at=?, updated_at=?
				WHERE status IN ('running','discovering') AND (expires_at <= ? OR (
				  updated_at < ? AND NOT EXISTS (
				    SELECT 1 FROM TF_sign_tasks t
				    WHERE t.id=TF_bilibili_live_sessions.task_id AND t.status IN ('running','retrying','pending')
				  )
				))`, now, now, now, cutoff)
			accountGuard = ` AND NOT EXISTS (
				SELECT 1 FROM TF_bilibili_live_sessions s
				WHERE s.account_id=TF_sign_tasks.account_id AND s.task_id<>TF_sign_tasks.id
				  AND s.status IN ('running','discovering') AND s.expires_at > ?
			)`
			args = append(args, now)
		}
		query := `UPDATE TF_sign_tasks SET status='running', attempts=attempts+1,
			locked_at=?, locked_by=?, started_at=COALESCE(started_at, ?), updated_at=?
			WHERE id = (SELECT id FROM TF_sign_tasks
				WHERE queue_name=?
				  AND (available_at IS NULL OR available_at <= ?)
				  AND (status='pending' OR (status='retrying' AND NOT (plugin_code='tieba' AND last_error_code='UPSTREAM_REQUEST_FAILED')))` +
			accountGuard + `
				ORDER BY priority DESC, id LIMIT 1)
			RETURNING id`
		err = s.store.Write.Get(&id, query, args...)
	}
	if err != nil {
		return nil, false
	}
	var task model.SignTask
	if err := s.store.Read.Get(&task, `SELECT * FROM TF_sign_tasks WHERE id = ?`, id); err != nil {
		return nil, false
	}
	return &task, true
}

func (s *TaskService) ExecuteTask(ctx context.Context, task *model.SignTask, workerID string) {
	ctx, done := s.registerRunCancel(ctx, task.ID)
	defer done()
	var runID int64
	defer func() {
		if rec := recover(); rec != nil {
			s.logger.Error("task worker panic",
				slog.Int64("task", task.ID), slog.Int64("run", runID), slog.Any("panic", rec))
			s.failTask(task, runID, sign.Fail("TASK_WORKER_PANIC", "任务执行异常，请稍后重试", 500), time.Now())
		}
	}()
	var currentStatus string
	if err := s.store.Read.Get(&currentStatus, `SELECT status FROM TF_sign_tasks WHERE id=?`, task.ID); err != nil || currentStatus != "running" {
		return
	}
	plugin, err := s.registry.Get(task.PluginCode)
	if err != nil {
		s.failTask(task, 0, err, time.Now())
		return
	}
	started := time.Now()
	now := database.Now()
	res, err := s.store.Write.Exec(`INSERT INTO TF_sign_runs
		(run_no, task_id, attempt_no, plugin_code, plugin_version, worker_id, status, started_at, created_at)
		VALUES(?,?,?,?,?,?, 'running', ?,?)`,
		secure.RandomHex(16), task.ID, task.Attempts, task.PluginCode, plugin.Metadata().Version, workerID, now, now)
	if err != nil {
		s.logger.Error("create run failed", slog.String("error", err.Error()))
		s.failTask(task, 0, sign.Fail("TASK_RUN_CREATE_FAILED", "创建执行记录失败", 500), started)
		return
	}
	runID, _ = res.LastInsertId()

	var ownerStatus string
	if err := s.store.Read.Get(&ownerStatus, `SELECT status FROM TF_users WHERE id = ?`, task.UserID); err != nil || ownerStatus != "active" {
		s.failTask(task, runID, respond.NewError("USER_DISABLED", "任务所属用户已停用", 403), started)
		return
	}

	acc, err := s.accounts.findOwned(task.UserID, task.AccountID)
	if err != nil {
		s.failTask(task, runID, err, started)
		return
	}
	if acc.Status != "active" {
		s.failTask(task, runID, respond.NewError("PLUGIN_ACCOUNT_DISABLED", "插件账号当前不可执行", 409), started)
		return
	}
	credentials, err := s.accounts.DecryptedCredential(acc)
	if err != nil {
		s.failTask(task, runID, err, started)
		return
	}
	if refreshing, ok := plugin.(sign.RefreshingValidator); ok {
		_, refreshed, err := refreshing.ValidateAccountWithRefresh(ctx, credentials)
		if err != nil {
			s.failTask(task, runID, err, started)
			return
		}
		if len(refreshed) > 0 {
			if err := s.accounts.MergeRuntimeCredentials(task.AccountID, refreshed); err != nil {
				s.logger.Error("merge pre-execution credentials failed", slog.String("error", err.Error()))
			}
			credentials = mergeMaps(credentials, refreshed)
		}
	}
	settingsMap := unmarshalMap(acc.SettingsJSON)
	profile := unmarshalMap(acc.ProfileJSON)
	summary := unmarshalMap(task.SummaryJSON)

	options := map[string]any{"profile": profile}
	if task.PluginCode == "tieba" {
		if task.TriggerType == "admin_rerun" && task.Attempts == 1 {
			options["force_refresh_forums"] = true
		} else if task.LastErrorCode != nil && *task.LastErrorCode == "UPSTREAM_REQUEST_FAILED" &&
			str(summary["request_failed_date"]) == time.Now().Format("2006-01-02") {
			options["retry_forum_ids"] = summary["request_failed_forum_ids"]
		}
	}

	reporter := &progressReporter{svc: s, task: task, runID: runID}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	result, execErr := plugin.Execute(ctx, &sign.Context{
		UserID:      task.UserID,
		AccountID:   task.AccountID,
		Action:      task.Action,
		Credentials: credentials,
		Settings:    settingsMap,
		Options:     options,
		Report:      reporter.push,
	})
	if execErr != nil {
		s.failTask(task, runID, execErr, started)
		return
	}
	s.completeTask(task, runID, plugin, result, started, reporter)
}

func (s *TaskService) completeTask(task *model.SignTask, runID int64, plugin sign.Plugin,
	result *sign.Result, started time.Time, reporter *progressReporter) {
	if result == nil {
		result = &sign.Result{}
	}
	counts := reporter.counts()
	if !reporter.used {
		counts = map[string]int{"total": 0, "success": 0, "already": 0, "skipped": 0, "failed": 0}
		sequence := 0
		for _, rec := range result.Records {
			s.saveRecord(task, runID, rec, sequence, counts)
			sequence++
		}
	}

	runStatus := "succeeded"
	if counts["failed"] > 0 {
		if counts["success"]+counts["already"] > 0 {
			runStatus = "partial"
		} else {
			runStatus = "failed"
		}
	}
	taskCounts, mergedRetry := mergeRetryCounts(task, counts)
	runStatus = mergeTaskStatus(runStatus, taskCounts, mergedRetry)
	credentialCode, credentialMessage := credentialFailureFromRecords(result.Records)

	finishedAt := database.Now()
	duration := int(time.Since(started).Milliseconds())
	summary := result.Summary
	if summary == nil {
		summary = map[string]any{}
	}
	summary = RedactMap(summary)
	if mergedRetry {
		summary["total"] = taskCounts["total"]
		summary["succeeded"] = taskCounts["success"]
		summary["already_done"] = taskCounts["already"]
		summary["failed"] = taskCounts["failed"]
	}

	retryFailure := transientFailure(task.PluginCode, result)
	if credentialCode != "" {
		retryFailure = nil
	}
	taskStatus := runStatus
	var availableAt any
	maxAttempts := task.MaxAttempts
	if retryFailure != nil && task.Attempts < MaxTiebaAttempts {
		taskStatus = "retrying"
		delay := retryDelaySeconds(task.Attempts)
		availableAt = database.Ts(time.Now().Add(time.Duration(delay) * time.Second))
		maxAttempts = extendedAttemptLimit(task.Attempts, task.MaxAttempts)
		summary["auto_retry"] = map[string]any{
			"scheduled":    true,
			"available_at": availableAt,
			"reason":       retryFailure["code"],
		}
	}

	var errCode, errMessage any
	if retryFailure != nil {
		errCode = retryFailure["code"]
		errMessage = RedactString(truncate(str(retryFailure["message"]), 500))
	} else if credentialCode != "" {
		errCode = credentialCode
		errMessage = RedactString(truncate(credentialMessage, 500))
	}

	tx, err := s.store.Write.Beginx()
	if err != nil {
		s.logger.Error("complete tx begin failed", slog.String("error", err.Error()))
		return
	}
	defer func() { _ = tx.Rollback() }()

	var finished any
	if taskStatus != "retrying" {
		finished = finishedAt
	}
	res, err := tx.Exec(`UPDATE TF_sign_tasks SET status=?, max_attempts=?, total_count=?, success_count=?,
		already_count=?, skipped_count=?, failed_count=?, summary_json=?, last_error_code=?, last_error_message=?,
		available_at=?, locked_at=NULL, locked_by=NULL, finished_at=?, updated_at=?
		WHERE id=? AND status='running' AND locked_by=?`,
		taskStatus, maxAttempts, taskCounts["total"], taskCounts["success"], taskCounts["already"], taskCounts["skipped"],
		taskCounts["failed"], mustJSON(summary), errCode, errMessage, availableAt, finished, finishedAt, task.ID, deref(task.LockedBy))
	if err != nil {
		return
	}
	if affected, _ := res.RowsAffected(); affected != 1 {
		s.logger.Warn("task finalization skipped: lock lost", slog.String("task", task.TaskNo))
		s.markRunLockLost(tx, runID)
		return
	}
	if _, err := tx.Exec(`UPDATE TF_sign_runs SET status=?, total_count=?, success_count=?, already_count=?,
		skipped_count=?, failed_count=?, error_code=?, error_message=?, summary_json=?, finished_at=?, duration_ms=?
		WHERE id=? AND status='running'`, runStatus, counts["total"], counts["success"], counts["already"], counts["skipped"],
		counts["failed"], errCode, errMessage, mustJSON(summary), finishedAt, duration, runID); err != nil {
		return
	}

	accountErrCode := errCode
	if accountErrCode == nil && runStatus == "failed" {
		accountErrCode = "PLUGIN_EXECUTION_FAILED"
	}
	accountCredentialFailed := credentialCode != "" || isCredentialFailureCode(str(errCode))
	profileJSON := any(nil)
	if len(result.ProfilePatch) > 0 {
		var acc model.PluginAccount
		if err := tx.Get(&acc, `SELECT * FROM TF_plugin_accounts WHERE id=?`, task.AccountID); err == nil {
			merged := mergeMaps(unmarshalMap(acc.ProfileJSON), result.ProfilePatch)
			profileJSON = mustJSON(merged)
		}
	}
	if _, err := tx.Exec(`UPDATE TF_plugin_accounts SET last_run_at=?, last_error_code=?, last_error_message=?,
		status=CASE WHEN ? THEN 'credential_expired' ELSE status END,
		profile_json=COALESCE(?, profile_json), updated_at=? WHERE id=?`,
		finishedAt, accountErrCode, errMessage, accountCredentialFailed, profileJSON, finishedAt, task.AccountID); err != nil {
		return
	}
	if err := tx.Commit(); err != nil {
		s.logger.Error("complete commit failed", slog.String("error", err.Error()))
		return
	}

	if len(result.Credentials) > 0 {
		if err := s.accounts.MergeRuntimeCredentials(task.AccountID, result.Credentials); err != nil {
			s.logger.Warn("merge refreshed credentials failed", slog.String("error", err.Error()))
		}
	}

	if s.audit != nil {
		s.audit.Record(task.UserID, "sign.task.finished", "sign_task", task.TaskNo, map[string]any{
			"status": taskStatus, "failed": counts["failed"], "total": counts["total"],
		}, deref(task.RequestID))
	}
	_ = plugin
}

// mergeTaskStatus 在贴吧补签叠加计数后，避免出现「succeeded 但仍有失败」。
func mergeTaskStatus(runStatus string, counts map[string]int, merged bool) string {
	if !merged || runStatus != "succeeded" || counts["failed"] <= 0 {
		return runStatus
	}
	if counts["success"]+counts["already"] > 0 {
		return "partial"
	}
	return "failed"
}

// mergeRetryCounts 在贴吧补签只处理失败贴吧时，把本次结果叠加到任务累计计数上。
func mergeRetryCounts(task *model.SignTask, run map[string]int) (map[string]int, bool) {
	out := make(map[string]int, len(run))
	for k, v := range run {
		out[k] = v
	}
	if task.PluginCode != "tieba" || task.LastErrorCode == nil ||
		*task.LastErrorCode != "UPSTREAM_REQUEST_FAILED" {
		return out, false
	}
	scheduleDate := deref(task.ScheduleDate)
	if scheduleDate == "" {
		scheduleDate = time.Now().Format("2006-01-02")
	}
	if str(unmarshalMap(task.SummaryJSON)["request_failed_date"]) != scheduleDate {
		return out, false
	}
	retried := run["total"] - run["failed"]
	out["success"] = task.SuccessCount + run["success"]
	out["already"] = task.AlreadyCount + run["already"]
	out["skipped"] = task.SkippedCount + run["skipped"]
	out["failed"] = task.FailedCount - retried
	if out["failed"] < 0 {
		out["failed"] = 0
	}
	out["total"] = task.TotalCount
	if out["total"] == 0 {
		out["total"] = out["success"] + out["already"] + out["skipped"] + out["failed"]
	}
	return out, true
}

func (s *TaskService) failTask(task *model.SignTask, runID int64, execErr error, started time.Time) {
	code := "PLUGIN_EXECUTION_FAILED"
	message := "插件执行失败，请稍后重试"
	var apiErr *respond.APIError
	var signErr *sign.Error
	switch {
	case errors.As(execErr, &apiErr):
		code = apiErr.Code
		message = apiErr.Message
	case errors.As(execErr, &signErr):
		code = signErr.Code
		message = signErr.Message
	default:
		s.logger.Error("plugin execution failed",
			slog.Int64("task", task.ID), slog.String("error", execErr.Error()))
	}
	message = RedactString(truncate(message, 500))
	credentialExpired := isCredentialFailureCode(code)
	userDisabled := code == "USER_DISABLED"
	continuous := task.PluginCode == "tieba" && code == "UPSTREAM_REQUEST_FAILED" &&
		task.Attempts < MaxTiebaAttempts
	ordinary := task.PluginCode != "tieba" && task.Attempts < task.MaxAttempts
	permanent := isPermanentFailureCode(code)
	retryable := !credentialExpired && !userDisabled && !permanent && (continuous || ordinary)

	nextStatus := "failed"
	var availableAt any
	if retryable {
		nextStatus = "retrying"
		availableAt = database.Ts(time.Now().Add(time.Duration(retryDelaySeconds(task.Attempts)) * time.Second))
	}
	maxAttempts := task.MaxAttempts
	if continuous {
		maxAttempts = extendedAttemptLimit(task.Attempts, task.MaxAttempts)
	}
	finishedAt := database.Now()
	duration := int(time.Since(started).Milliseconds())

	tx, err := s.store.Write.Beginx()
	if err != nil {
		return
	}
	defer func() { _ = tx.Rollback() }()
	var finished any
	if nextStatus != "retrying" {
		finished = finishedAt
	}
	res, err := tx.Exec(`UPDATE TF_sign_tasks SET status=?, max_attempts=?, failed_count=MAX(failed_count,1),
		last_error_code=?, last_error_message=?, available_at=?, locked_at=NULL, locked_by=NULL,
		finished_at=?, updated_at=? WHERE id=? AND status='running' AND locked_by=?`,
		nextStatus, maxAttempts, code, message, availableAt, finished, finishedAt, task.ID, deref(task.LockedBy))
	if err != nil {
		return
	}
	if affected, _ := res.RowsAffected(); affected != 1 {
		s.logger.Warn("task failure skipped: lock lost", slog.String("task", task.TaskNo))
		s.markRunLockLost(tx, runID)
		return
	}
	if runID > 0 {
		if _, err := tx.Exec(`UPDATE TF_sign_runs SET status='failed', failed_count=1, error_code=?, error_message=?,
			exception_class=?, finished_at=?, duration_ms=? WHERE id=? AND status='running'`,
			code, message, reflectType(execErr), finishedAt, duration, runID); err != nil {
			return
		}
	}

	accountErr := any(code)
	accountErrMessage := any(message)
	if (!credentialExpired && nextStatus == "retrying") || userDisabled {
		accountErr = nil
		accountErrMessage = nil
	}
	_, _ = tx.Exec(`UPDATE TF_plugin_accounts SET last_run_at=?, last_error_code=?, last_error_message=?,
		status=CASE WHEN ? THEN 'credential_expired' ELSE status END, updated_at=? WHERE id=?`,
		finishedAt, accountErr, accountErrMessage, credentialExpired, finishedAt, task.AccountID)
	if err := tx.Commit(); err != nil {
		s.logger.Error("fail task commit failed", slog.String("error", err.Error()))
	}
}

func (s *TaskService) markRunLockLost(tx *sqlx.Tx, runID int64) {
	if runID <= 0 || tx == nil {
		return
	}
	var taskStatus string
	_ = tx.Get(&taskStatus, `SELECT t.status FROM TF_sign_runs r
		JOIN TF_sign_tasks t ON t.id = r.task_id WHERE r.id = ?`, runID)
	now := database.Now()
	if taskStatus == "cancelled" {
		_, _ = tx.Exec(`UPDATE TF_sign_runs SET status='cancelled', failed_count=MAX(failed_count,1),
			error_code='TASK_CANCELLED', error_message='任务已取消，本次执行结果未写入任务', finished_at=?
			WHERE id=? AND status='running'`, now, runID)
	} else {
		_, _ = tx.Exec(`UPDATE TF_sign_runs SET status='failed', failed_count=MAX(failed_count,1),
			error_code='TASK_LOCK_LOST', error_message='任务锁已失效，本次执行结果未写入任务', finished_at=?
			WHERE id=? AND status='running'`, now, runID)
	}
	_ = tx.Commit()
}

func (s *TaskService) registerRunCancel(parent context.Context, taskID int64) (context.Context, func()) {
	ctx, cancel := context.WithCancel(parent)
	entry := &runCancel{cancel: cancel}
	s.runMu.Lock()
	if s.runCancels == nil {
		s.runCancels = make(map[int64]*runCancel)
	}
	s.runCancels[taskID] = entry
	s.runMu.Unlock()
	return ctx, func() {
		cancel()
		s.runMu.Lock()
		if s.runCancels[taskID] == entry {
			delete(s.runCancels, taskID)
		}
		s.runMu.Unlock()
	}
}

func (s *TaskService) cancelRun(taskID int64) {
	s.runMu.Lock()
	entry := s.runCancels[taskID]
	s.runMu.Unlock()
	if entry != nil {
		entry.cancel()
	}
}

// CancelUserRuns 取消指定用户当前正在执行的签到/直播任务。
func (s *TaskService) CancelUserRuns(userID int64) {
	var ids []int64
	if err := s.store.Read.Select(&ids, `SELECT id FROM TF_sign_tasks WHERE user_id=? AND status='running'`, userID); err != nil {
		return
	}
	for _, id := range ids {
		s.cancelRun(id)
	}
}

// RecoverStale 处理 Worker 崩溃后遗留的 running 任务。
func (s *TaskService) RecoverStale(timeoutSeconds, limit int) int {
	if timeoutSeconds < 300 {
		timeoutSeconds = 300
	}
	if limit <= 0 {
		limit = 100
	}
	nowTime := time.Now()
	cutoff := database.Ts(nowTime.Add(-time.Duration(timeoutSeconds) * time.Second))
	liveCutoff := database.Ts(nowTime.Add(-liveRecoverFallback))
	liveRecent := database.Ts(nowTime.Add(-liveRecoverIdle))
	liveNow := database.Ts(nowTime)
	rows := []model.SignTask{}
	if err := s.store.Read.Select(&rows, `SELECT * FROM TF_sign_tasks
		WHERE status='running' AND locked_at IS NOT NULL AND (
		  (queue_name <> ? AND locked_at < ?)
		  OR (queue_name = ? AND locked_at < ? AND NOT EXISTS (
		    SELECT 1 FROM TF_bilibili_live_sessions s
		    WHERE s.task_id = TF_sign_tasks.id AND s.status IN ('discovering','running')
		      AND s.expires_at > ? AND s.updated_at >= ?
		  ))
		)
		ORDER BY locked_at LIMIT ?`, QueueBilibiliLive, cutoff, QueueBilibiliLive, liveCutoff, liveNow, liveRecent, limit); err != nil {
		return 0
	}
	recovered := 0
	for i := range rows {
		task := &rows[i]
		continuous := task.PluginCode == "tieba" && task.LastErrorCode != nil &&
			*task.LastErrorCode == "UPSTREAM_REQUEST_FAILED" && task.Attempts < MaxTiebaAttempts
		ordinary := task.PluginCode != "tieba" && task.Attempts < task.MaxAttempts
		failed := !continuous && !ordinary
		now := database.Now()
		status := "retrying"
		if failed {
			status = "failed"
		}
		maxAttempts := task.MaxAttempts
		if continuous {
			maxAttempts = extendedAttemptLimit(task.Attempts, task.MaxAttempts)
		}
		var availableAt, finished any
		if !failed {
			availableAt = now
		} else {
			finished = now
		}
		tx, err := s.store.Write.Beginx()
		if err != nil {
			continue
		}
		res, err := tx.Exec(`UPDATE TF_sign_tasks SET status=?, max_attempts=?, available_at=?,
			locked_at=NULL, locked_by=NULL, last_error_code='WORKER_TIMEOUT',
			last_error_message='执行进程超时或已退出', finished_at=?, updated_at=?
			WHERE id=? AND status='running' AND locked_at=?`,
			status, maxAttempts, availableAt, finished, now, task.ID, task.LockedAt)
		if err != nil {
			_ = tx.Rollback()
			continue
		}
		if affected, _ := res.RowsAffected(); affected != 1 {
			_ = tx.Rollback()
			continue
		}
		if _, err := tx.Exec(`UPDATE TF_sign_runs SET status='failed', failed_count=MAX(failed_count,1),
			error_code='WORKER_TIMEOUT', error_message='执行进程超时或已退出', finished_at=? 
			WHERE task_id=? AND status='running'`, now, task.ID); err != nil {
			_ = tx.Rollback()
			continue
		}
		if err := tx.Commit(); err != nil {
			continue
		}
		recovered++
	}
	return recovered
}

// ---------- 记录写入 ----------

type progressReporter struct {
	svc    *TaskService
	task   *model.SignTask
	runID  int64
	used   bool
	mu     sync.Mutex
	totals map[string]int
	seq    int
}

func (p *progressReporter) push(rec sign.Record) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.totals == nil {
		p.totals = map[string]int{"total": 0, "success": 0, "already": 0, "skipped": 0, "failed": 0}
	}
	p.used = true
	p.seq++
	p.svc.saveRecord(p.task, p.runID, rec, p.seq, p.totals)
}

func (p *progressReporter) counts() map[string]int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.totals == nil {
		return map[string]int{"total": 0, "success": 0, "already": 0, "skipped": 0, "failed": 0}
	}
	out := make(map[string]int, len(p.totals))
	for k, v := range p.totals {
		out[k] = v
	}
	return out
}

func (s *TaskService) saveRecord(task *model.SignTask, runID int64, rec sign.Record, sequence int, counts map[string]int) {
	status := rec.Status
	if status == "" {
		status = "succeeded"
	}
	now := database.Now()
	message := nullableString(RedactString(truncate(rec.Message, 500)))
	res, err := s.store.Write.Exec(`INSERT INTO TF_sign_records
		(task_id, run_id, user_id, account_id, plugin_code, record_key, sequence_no, schema_version, action,
		 target_type, target_id, target_name, status, result_code, message, reward_json, metrics_json,
		 started_at, finished_at, created_at)
		VALUES(?,?,?,?,?,?,?,1,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(run_id, record_key) DO NOTHING`,
		task.ID, runID, task.UserID, task.AccountID, task.PluginCode, rec.Key, sequence, rec.Action,
		nullableString(rec.TargetType), nullableString(rec.TargetID), nullableString(rec.TargetName),
		status, nullableString(rec.Code), message,
		jsonOrNil(rec.Rewards), jsonOrNil(rec.Metrics), now, now, now)
	if err != nil {
		s.logger.Warn("save record failed", slog.String("error", err.Error()), slog.String("key", rec.Key))
	} else if affected, _ := res.RowsAffected(); affected == 1 {
		counts["total"]++
		switch status {
		case "succeeded":
			counts["success"]++
		case "already_done":
			counts["already"]++
		case "skipped":
			counts["skipped"]++
		case "failed":
			counts["failed"]++
		}
	} else {
		_, _ = s.store.Write.Exec(`UPDATE TF_sign_records SET status=?, result_code=?, message=?,
			reward_json=?, metrics_json=?, finished_at=?
			WHERE run_id=? AND record_key=?`,
			status, nullableString(rec.Code), message, jsonOrNil(rec.Rewards), jsonOrNil(rec.Metrics), now, runID, rec.Key)
	}
	_, _ = s.store.Write.Exec(`UPDATE TF_sign_tasks SET total_count=?, success_count=?, already_count=?,
		skipped_count=?, failed_count=?, updated_at=? WHERE id=?`,
		counts["total"], counts["success"], counts["already"], counts["skipped"], counts["failed"], now, task.ID)
}

// ---------- 展示 ----------

func (s *TaskService) present(task *model.SignTask) map[string]any {
	status := task.Status
	// 对齐 PHP SignTaskService::present：对外展示时把 partial 归一为 completed，
	// 但数据库内部状态仍保留 partial 以支持重试与统计。
	if status == "partial" {
		status = "completed"
	}
	var lastError any
	if task.LastErrorCode != nil {
		lastError = map[string]any{"code": *task.LastErrorCode, "message": deref(task.LastErrorMessage)}
	}
	return map[string]any{
		"task_no":       task.TaskNo,
		"account_id":    task.AccountID,
		"plugin_code":   task.PluginCode,
		"action":        task.Action,
		"trigger_type":  task.TriggerType,
		"status":        status,
		"schedule_date": task.ScheduleDate,
		"attempts":      task.Attempts,
		"max_attempts":  task.MaxAttempts,
		"counts": map[string]any{
			"total": task.TotalCount, "success": task.SuccessCount,
			"already": task.AlreadyCount, "skipped": task.SkippedCount, "failed": task.FailedCount,
		},
		"summary":      unmarshalMap(task.SummaryJSON),
		"last_error":   lastError,
		"scheduled_at": task.ScheduledAt,
		"started_at":   task.StartedAt,
		"finished_at":  task.FinishedAt,
		"created_at":   task.CreatedAt,
		"updated_at":   task.UpdatedAt,
	}
}

func (s *TaskService) findOwned(userID int64, taskNo string) (*model.SignTask, error) {
	var task model.SignTask
	err := s.store.Read.Get(&task, `SELECT * FROM TF_sign_tasks WHERE task_no=? AND user_id=?`, taskNo, userID)
	if err != nil {
		return nil, respond.NewError("SIGN_TASK_NOT_FOUND", "签到任务不存在", 404)
	}
	return &task, nil
}

func (s *TaskService) FindOwnedForAdmin(taskNo string) (*model.SignTask, error) {
	var task model.SignTask
	if err := s.store.Read.Get(&task, `SELECT * FROM TF_sign_tasks WHERE task_no=?`, taskNo); err != nil {
		return nil, respond.NewError("SIGN_TASK_NOT_FOUND", "签到任务不存在", 404)
	}
	return &task, nil
}

// ---------- 重试策略 ----------

func transientFailure(pluginCode string, result *sign.Result) map[string]any {
	if pluginCode != "tieba" || result == nil {
		return nil
	}
	for _, rec := range result.Records {
		if rec.Status == "failed" && rec.Code == "UPSTREAM_REQUEST_FAILED" {
			msg := strings.TrimSpace(rec.Message)
			if msg == "" {
				msg = "第三方平台请求失败，稍后自动补签"
			}
			return map[string]any{"code": rec.Code, "message": msg}
		}
	}
	return nil
}

func retryDelaySeconds(attempts int) int {
	delay := 60 * maxInt(1, attempts)
	if delay < 60 {
		delay = 60
	}
	if delay > 900 {
		delay = 900
	}
	return delay
}

func extendedAttemptLimit(attempts, current int) int {
	next := attempts + 1
	if next < current {
		next = current
	}
	if next > MaxTiebaAttempts {
		next = MaxTiebaAttempts
	}
	return next
}

// ---------- 分页 ----------

func paginate(filters map[string]any, defaultPerPage int) (page, perPage, offset int) {
	perPage = asInt(filters["per_page"])
	if perPage == 0 {
		perPage = asInt(filters["limit"])
	}
	if perPage <= 0 {
		perPage = defaultPerPage
	}
	perPage = clampInt(perPage, 1, 100)
	// 前端部分列表使用 offset 分页，统一在这里兼容，避免忽略 offset 后永远返回第一页。
	if raw := asInt(filters["offset"]); raw > 0 {
		offset = raw
		page = offset/perPage + 1
		return
	}
	page = asInt(filters["page"])
	if page < 1 {
		page = 1
	}
	offset = (page - 1) * perPage
	return
}

func pageResult(items []map[string]any, total, page, perPage, offset int) map[string]any {
	totalPages := (total + perPage - 1) / perPage
	if totalPages < 1 {
		totalPages = 1
	}
	return map[string]any{
		"items":       items,
		"total":       total,
		"page":        page,
		"per_page":    perPage,
		"total_pages": totalPages,
		"limit":       perPage,
		"offset":      offset,
	}
}

func parseJSONText(v any) any {
	switch t := v.(type) {
	case string:
		return parseJSONTextDefault(t)
	case []byte:
		return parseJSONTextDefault(string(t))
	default:
		return v
	}
}

func parseJSONTextDefault(v any) any {
	s, ok := v.(string)
	if !ok {
		return map[string]any{}
	}
	out := map[string]any{}
	if err := unmarshalInto([]byte(s), &out); err != nil {
		return map[string]any{}
	}
	return out
}

func escapeLike(v string) string {
	r := strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`)
	return r.Replace(v)
}

func unique(list []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(list))
	for _, v := range list {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func reflectType(v any) string {
	if v == nil {
		return ""
	}
	return typeName(v)
}
