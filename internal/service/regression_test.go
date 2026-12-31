package service

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tfcloud/internal/config"
	"tfcloud/internal/database"
	"tfcloud/internal/model"
	"tfcloud/internal/plugins"
	"tfcloud/internal/secure"
	"tfcloud/internal/sign"
)

func newTestStore(t *testing.T) *database.Store {
	t.Helper()
	store, err := database.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	return store
}

func insertTestUser(t *testing.T, store *database.Store) int64 {
	t.Helper()
	now := database.Now()
	res, err := store.Write.Exec(`INSERT INTO TF_users(username, username_norm, role, status, created_at, updated_at)
		VALUES('u1','u1','user','active',?,?)`, now, now)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	return id
}

func insertTestAccount(t *testing.T, store *database.Store, userID int64) int64 {
	t.Helper()
	now := database.Now()
	res, err := store.Write.Exec(`INSERT INTO TF_plugin_accounts(user_id, plugin_code, status, created_at, updated_at)
		VALUES(?,'tieba','active',?,?)`, userID, now, now)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	return id
}

func insertTestTask(t *testing.T, store *database.Store, userID, accountID int64, taskNo, queue string) int64 {
	t.Helper()
	now := database.Now()
	res, err := store.Write.Exec(`INSERT INTO TF_sign_tasks
		(task_no, user_id, account_id, plugin_code, queue_name, action, trigger_type, schedule_date,
		 status, available_at, created_at, updated_at)
		VALUES(?,?,?,'tieba',?,'daily_sign','schedule',?, 'pending', ?, ?, ?)`,
		taskNo, userID, accountID, queue, now[:10], now, now, now)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	return id
}

func TestClaimBilibiliLiveBlocksSameAccountConcurrentSession(t *testing.T) {
	store := newTestStore(t)
	userID := insertTestUser(t, store)
	accountID := insertTestAccount(t, store, userID)
	runningID := insertTestTask(t, store, userID, accountID, "live-running", QueueBilibiliLive)
	pendingID := insertTestTask(t, store, userID, accountID, "live-pending", QueueBilibiliLive)
	now := database.Now()
	if _, err := store.Write.Exec(`UPDATE TF_sign_tasks SET status='running', locked_by='old-worker' WHERE id=?`, runningID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Write.Exec(`INSERT INTO TF_bilibili_live_sessions
		(session_no, task_id, run_id, user_id, account_id, status, target_heartbeat_count, max_failures, max_rooms,
		 settings_json, expires_at, started_at, created_at, updated_at)
		VALUES('s1', ?, 1, ?, ?, 'running', 70, 5, 5, '{}', ?, ?, ?, ?)`,
		runningID, userID, accountID, database.Ts(time.Now().Add(time.Hour)), now, now, now); err != nil {
		t.Fatal(err)
	}
	svc := &TaskService{store: store}
	if task, ok := svc.Claim("worker-live", QueueBilibiliLive); ok {
		t.Fatalf("同账号已有直播会话时不应领取新任务，实际领取 %v", task.ID)
	}
	if _, err := store.Write.Exec(`UPDATE TF_bilibili_live_sessions SET status='expired' WHERE session_no='s1'`); err != nil {
		t.Fatal(err)
	}
	task, ok := svc.Claim("worker-live", QueueBilibiliLive)
	if !ok || task.ID != pendingID {
		t.Fatalf("会话结束后应能领取等待任务，实际 ok=%v task=%v", ok, task)
	}
}

func TestClaimRoutesByQueue(t *testing.T) {
	store := newTestStore(t)
	userID := insertTestUser(t, store)
	accountID := insertTestAccount(t, store, userID)
	defaultID := insertTestTask(t, store, userID, accountID, "task-default", QueueDefault)
	liveID := insertTestTask(t, store, userID, accountID, "task-live", QueueBilibiliLive)

	svc := &TaskService{store: store}

	task, ok := svc.Claim("worker-sign", QueueDefault)
	if !ok || task.ID != defaultID {
		t.Fatalf("default worker 应领取 default 任务，实际 ok=%v id=%v", ok, task)
	}
	task, ok = svc.Claim("worker-live", QueueBilibiliLive)
	if !ok || task.ID != liveID {
		t.Fatalf("live worker 应领取 bilibili_live 任务，实际 ok=%v id=%v", ok, task)
	}
	if _, ok := svc.Claim("worker-live", QueueBilibiliLive); ok {
		t.Fatal("没有剩余直播任务时不应领取到其他队列任务")
	}
}

func TestDeleteUserRemovesOwnedData(t *testing.T) {
	store := newTestStore(t)
	userID := insertTestUser(t, store)
	accountID := insertTestAccount(t, store, userID)
	taskID := insertTestTask(t, store, userID, accountID, "task-delete", QueueDefault)
	now := database.Now()
	runRes, err := store.Write.Exec(`INSERT INTO TF_sign_runs(run_no, task_id, attempt_no, plugin_code, started_at, created_at)
		VALUES('run-1',?,1,'tieba',?,?)`, taskID, now, now)
	if err != nil {
		t.Fatal(err)
	}
	runID, _ := runRes.LastInsertId()
	if _, err := store.Write.Exec(`INSERT INTO TF_sign_records
		(task_id, run_id, user_id, account_id, plugin_code, record_key, action, status, created_at)
		VALUES(?,?,?,?,'tieba','record-1','daily_sign','succeeded',?)`, taskID, runID, userID, accountID, now); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Write.Exec(`INSERT INTO TF_bilibili_live_sessions
		(session_no, task_id, run_id, user_id, account_id, expires_at, started_at, created_at, updated_at)
		VALUES('session-1',?,?,?,?,?,?,?,?)`, taskID, runID, userID, accountID, now, now, now, now); err != nil {
		t.Fatal(err)
	}

	admin := NewAdmin(store, &config.Config{}, nil, nil, nil, NewAudit(store), nil, nil, nil)
	if err := admin.DeleteUser(userID, 999); err != nil {
		t.Fatalf("删除用户失败: %v", err)
	}

	for _, table := range []string{"TF_users", "TF_plugin_accounts", "TF_sign_tasks", "TF_sign_runs", "TF_sign_records", "TF_bilibili_live_sessions"} {
		var count int
		if err := store.Read.Get(&count, `SELECT COUNT(1) FROM `+table); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Fatalf("%s 应被级联清理，实际剩余 %d 行", table, count)
		}
	}
}

func TestReenableAccountSchedulesNextRun(t *testing.T) {
	store := newTestStore(t)
	userID := insertTestUser(t, store)
	accountID := insertTestAccount(t, store, userID)
	if _, err := store.Write.Exec(`UPDATE TF_plugin_accounts SET status='disabled', next_run_at=NULL WHERE id=?`, accountID); err != nil {
		t.Fatal(err)
	}

	svc := &AccountService{store: store}
	if _, err := svc.Update(context.Background(), userID, accountID, map[string]any{"status": "active"}); err != nil {
		t.Fatalf("启用账号失败: %v", err)
	}

	var nextRun *string
	if err := store.Read.Get(&nextRun, `SELECT next_run_at FROM TF_plugin_accounts WHERE id=?`, accountID); err != nil {
		t.Fatal(err)
	}
	if nextRun == nil || *nextRun == "" {
		t.Fatal("重新启用账号后应重新计算 next_run_at")
	}
}

func TestCancelAppliesToRunningAndPendingTasks(t *testing.T) {
	store := newTestStore(t)
	userID := insertTestUser(t, store)
	accountID := insertTestAccount(t, store, userID)
	taskID := insertTestTask(t, store, userID, accountID, "task-cancel", QueueDefault)

	svc := &TaskService{store: store}
	if _, err := store.Write.Exec(`UPDATE TF_sign_tasks SET status='running' WHERE id=?`, taskID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Cancel(userID, "task-cancel"); err != nil {
		t.Fatalf("running 任务应允许取消: %v", err)
	}

	if _, err := store.Write.Exec(`UPDATE TF_sign_tasks SET status='pending', finished_at=NULL WHERE id=?`, taskID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Cancel(userID, "task-cancel"); err != nil {
		t.Fatalf("pending 任务应允许取消: %v", err)
	}
}

func TestDispatchDueSkipsDisabledUser(t *testing.T) {
	store := newTestStore(t)
	userID := insertTestUser(t, store)
	accountID := insertTestAccount(t, store, userID)
	now := database.Now()
	if _, err := store.Write.Exec(`UPDATE TF_users SET status='disabled' WHERE id=?`, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Write.Exec(`UPDATE TF_plugin_accounts SET next_run_at=? WHERE id=?`, now, accountID); err != nil {
		t.Fatal(err)
	}

	svc := &TaskService{store: store}
	if n := svc.DispatchDue(10); n != 0 {
		t.Fatalf("停用用户不应产生调度任务，实际 %d", n)
	}
	var tasks int
	if err := store.Read.Get(&tasks, `SELECT COUNT(1) FROM TF_sign_tasks`); err != nil {
		t.Fatal(err)
	}
	if tasks != 0 {
		t.Fatalf("停用用户不应产生任务，实际 %d 条", tasks)
	}
}

func TestMergeRetryCountsAccumulatesTiebaRetry(t *testing.T) {
	code := "UPSTREAM_REQUEST_FAILED"
	summary := `{"request_failed_date":"` + time.Now().Format("2006-01-02") + `"}`
	task := &model.SignTask{
		PluginCode: "tieba", LastErrorCode: &code, SummaryJSON: &summary,
		TotalCount: 10, SuccessCount: 9, FailedCount: 1,
	}
	merged, ok := mergeRetryCounts(task, map[string]int{"total": 1, "success": 1, "already": 0, "skipped": 0, "failed": 0})
	if !ok {
		t.Fatal("贴吧补签应触发累计计数合并")
	}
	if merged["total"] != 10 || merged["success"] != 10 || merged["failed"] != 0 {
		t.Fatalf("累计结果错误: %#v", merged)
	}
}

func TestQQVerificationContentReadableFromSecrets(t *testing.T) {
	store := newTestStore(t)
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{5}, 32))
	cfg := &config.Config{AppKey: "base64:" + key, CredentialKeyVersion: 1}
	settings := NewSettings(store, cfg)

	if _, err := settings.Update("site", map[string]any{"qq_relay_verification_content": "verify-token"}, 0); err != nil {
		t.Fatalf("保存校验内容失败: %v", err)
	}
	public := settings.Group("site")
	if got := str(public["qq_relay_verification_content"]); got != "" {
		t.Fatalf("普通 Group 不应暴露 Secret，实际 %q", got)
	}
	group, err := settings.GroupWithSecrets("site")
	if err != nil {
		t.Fatal(err)
	}
	if got := str(group["qq_relay_verification_content"]); got != "verify-token" {
		t.Fatalf("GroupWithSecrets 应返回校验内容，实际 %q", got)
	}
}

func insertMailTask(t *testing.T, store *database.Store, taskNo, status string) int64 {
	t.Helper()
	now := database.Now()
	res, err := store.Write.Exec(`INSERT INTO TF_mail_tasks(task_no, template_code, subject, status, total_count, created_at, updated_at)
		VALUES(?, 'custom', 'test', ?, 1, ?, ?)`, taskNo, status, now, now)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	return id
}

func insertMailRecord(t *testing.T, store *database.Store, taskID int64, status string, attempts int, updatedAt string) int64 {
	t.Helper()
	res, err := store.Write.Exec(`INSERT INTO TF_mail_records
		(task_id, message_no, recipient, recipient_hash, subject, status, attempts, max_attempts, created_at, updated_at)
		VALUES(?, ?, 'a@example.com', 'hash', 'test', ?, ?, 3, ?, ?)`,
		taskID, fmt.Sprintf("msg-%d-%s-%d", taskID, status, attempts), status, attempts, updatedAt, updatedAt)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	return id
}

func TestRefreshTaskStatsMarksAllFailedAsFailed(t *testing.T) {
	store := newTestStore(t)
	taskID := insertMailTask(t, store, "mail-all-failed", "running")
	insertMailRecord(t, store, taskID, "failed", 3, database.Now())

	svc := &MailService{store: store}
	svc.refreshTaskStats()

	var status string
	if err := store.Read.Get(&status, `SELECT status FROM TF_mail_tasks WHERE id=?`, taskID); err != nil {
		t.Fatal(err)
	}
	if status != "failed" {
		t.Fatalf("全部失败的任务应标记 failed，实际 %q", status)
	}
}

func TestMailRetryWithoutFailedRecordsKeepsStatus(t *testing.T) {
	store := newTestStore(t)
	taskID := insertMailTask(t, store, "mail-retry", "succeeded")
	insertMailRecord(t, store, taskID, "sent", 1, database.Now())

	svc := &MailService{store: store}
	out, err := svc.Retry("mail-retry")
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := out["requeued"].(int64); n != 0 {
		t.Fatalf("没有失败记录时不应重新入队任何邮件，实际 %d", n)
	}
	var status string
	if err := store.Read.Get(&status, `SELECT status FROM TF_mail_tasks WHERE id=?`, taskID); err != nil {
		t.Fatal(err)
	}
	if status != "succeeded" {
		t.Fatalf("无失败记录时不应把任务改回 pending，实际 %q", status)
	}
}

func TestRecoverStaleSending(t *testing.T) {
	store := newTestStore(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := &MailService{store: store, logger: logger}
	old := database.Ts(time.Now().Add(-time.Hour))

	taskID := insertMailTask(t, store, "mail-stale", "running")
	recordID := insertMailRecord(t, store, taskID, "sending", 1, old)
	if n := svc.RecoverStaleSending(time.Minute, 10); n != 1 {
		t.Fatalf("应恢复 1 条 sending 记录，实际 %d", n)
	}
	var status string
	if err := store.Read.Get(&status, `SELECT status FROM TF_mail_records WHERE id=?`, recordID); err != nil {
		t.Fatal(err)
	}
	if status != "pending" {
		t.Fatalf("未达最大次数的记录应回到 pending，实际 %q", status)
	}

	taskID2 := insertMailTask(t, store, "mail-stale-max", "running")
	recordID2 := insertMailRecord(t, store, taskID2, "sending", 3, old)
	if n := svc.RecoverStaleSending(time.Minute, 10); n != 1 {
		t.Fatalf("应恢复 1 条 sending 记录，实际 %d", n)
	}
	if err := store.Read.Get(&status, `SELECT status FROM TF_mail_records WHERE id=?`, recordID2); err != nil {
		t.Fatal(err)
	}
	if status != "failed" {
		t.Fatalf("达到最大次数的记录应标记 failed，实际 %q", status)
	}
	var taskStatus string
	if err := store.Read.Get(&taskStatus, `SELECT status FROM TF_mail_tasks WHERE id=?`, taskID2); err != nil {
		t.Fatal(err)
	}
	if taskStatus != "failed" {
		t.Fatalf("全部失败后任务应标记 failed，实际 %q", taskStatus)
	}
}

func TestPresentMapsPartialToCompleted(t *testing.T) {
	svc := &TaskService{}
	out := svc.present(&model.SignTask{Status: "partial"})
	if out["status"] != "completed" {
		t.Fatalf("partial 展示状态应归一为 completed（对齐 PHP），实际 %v", out["status"])
	}
	if other := svc.present(&model.SignTask{Status: "succeeded"}); other["status"] != "succeeded" {
		t.Fatalf("succeeded 应保持原状，实际 %v", other["status"])
	}
}

func TestPublicSiteIncludesCounts(t *testing.T) {
	store := newTestStore(t)
	userID := insertTestUser(t, store)
	accountID := insertTestAccount(t, store, userID)
	now := database.Now()
	if _, err := store.Write.Exec(`INSERT INTO TF_sign_tasks
		(task_no, user_id, account_id, plugin_code, queue_name, action, trigger_type, schedule_date, status, created_at, updated_at)
		VALUES('site-task', ?, ?, 'tieba', 'default', 'daily_sign', 'schedule', ?, 'succeeded', ?, ?)`,
		userID, accountID, now[:10], now, now); err != nil {
		t.Fatal(err)
	}

	settings := NewSettings(store, &config.Config{})
	site := settings.PublicSite()
	if got, _ := site["user_count"].(int); got != 1 {
		t.Fatalf("user_count 应为 1，实际 %v", site["user_count"])
	}
	if got, _ := site["today_signed_accounts"].(int); got != 1 {
		t.Fatalf("today_signed_accounts 应为 1，实际 %v", site["today_signed_accounts"])
	}
}

func TestLiveOutcome(t *testing.T) {
	cases := []struct {
		completed, partial, failed, skipped int
		status                              string
		success, failedCount                int
	}{
		{3, 0, 0, 0, "succeeded", 3, 0},
		{2, 1, 0, 0, "partial", 2, 1},
		{2, 0, 1, 0, "partial", 2, 1},
		{0, 2, 1, 0, "failed", 0, 3},
		{0, 0, 2, 0, "failed", 0, 2},
		{0, 0, 1, 2, "partial", 0, 1},
		{0, 0, 0, 2, "succeeded", 0, 0},
	}
	for _, tc := range cases {
		status, success, failed := liveOutcome(tc.completed, tc.partial, tc.failed, tc.skipped)
		if status != tc.status || success != tc.success || failed != tc.failedCount {
			t.Fatalf("liveOutcome(%d,%d,%d,%d) = (%s,%d,%d)，期望 (%s,%d,%d)",
				tc.completed, tc.partial, tc.failed, tc.skipped, status, success, failed, tc.status, tc.success, tc.failedCount)
		}
	}
}

func TestExpireStaleSessionsKeepsRetryingTaskProgress(t *testing.T) {
	store := newTestStore(t)
	userID := insertTestUser(t, store)
	accountID := insertTestAccount(t, store, userID)
	taskID := insertTestTask(t, store, userID, accountID, "live-retrying", QueueBilibiliLive)
	if _, err := store.Write.Exec(`UPDATE TF_sign_tasks SET status='retrying' WHERE id=?`, taskID); err != nil {
		t.Fatal(err)
	}
	old := database.Ts(time.Now().Add(-30 * time.Minute))
	if _, err := store.Write.Exec(`INSERT INTO TF_bilibili_live_sessions
		(session_no, task_id, run_id, user_id, account_id, status, target_heartbeat_count, max_failures, max_rooms,
		 settings_json, expires_at, started_at, created_at, updated_at)
		VALUES('retry-session', ?, 1, ?, ?, 'running', 70, 5, 5, '{}', ?, ?, ?, ?)`,
		taskID, userID, accountID, database.Ts(time.Now().Add(time.Hour)), old, old, old); err != nil {
		t.Fatal(err)
	}
	svc := &LiveService{store: store}
	svc.expireStaleSessions()
	var status string
	if err := store.Read.Get(&status, `SELECT status FROM TF_bilibili_live_sessions WHERE session_no='retry-session'`); err != nil {
		t.Fatal(err)
	}
	if status != "running" {
		t.Fatalf("retrying 任务的有效会话不应被过期，实际 %q", status)
	}
}

func TestLiveFinishPersistsSkippedCounts(t *testing.T) {
	store := newTestStore(t)
	userID := insertTestUser(t, store)
	accountID := insertTestAccount(t, store, userID)
	now := database.Now()
	res, err := store.Write.Exec(`INSERT INTO TF_sign_tasks
		(task_no, user_id, account_id, plugin_code, queue_name, action, trigger_type, status,
		 attempts, max_attempts, locked_by, created_at, updated_at)
		VALUES('live-finish', ?, ?, 'bilibili', 'bilibili_live', 'live_fans_medal', 'schedule', 'running',
		 1, 24, 'worker-live', ?, ?)`, userID, accountID, now, now)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := res.LastInsertId()
	var task model.SignTask
	if err := store.Read.Get(&task, `SELECT * FROM TF_sign_tasks WHERE id=?`, taskID); err != nil {
		t.Fatal(err)
	}
	svc := &LiveService{store: store}
	runID, err := svc.startRun(&task, "worker-live", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	svc.finish(&task, nil, runID, "partial", 2, 0, 3, 1, "BILIBILI_LIVE_PARTIAL", "混合结果",
		map[string]any{"rooms_succeeded": 2, "rooms_skipped": 3, "rooms_failed": 1})

	var gotTask struct {
		Total   int `db:"total_count"`
		Success int `db:"success_count"`
		Already int `db:"already_count"`
		Skipped int `db:"skipped_count"`
		Failed  int `db:"failed_count"`
	}
	if err := store.Read.Get(&gotTask, `SELECT total_count, success_count, already_count, skipped_count, failed_count
		FROM TF_sign_tasks WHERE id=?`, taskID); err != nil {
		t.Fatal(err)
	}
	if gotTask.Total != 6 || gotTask.Success != 2 || gotTask.Already != 0 || gotTask.Skipped != 3 || gotTask.Failed != 1 {
		t.Fatalf("任务计数不正确: %+v", gotTask)
	}
	var gotRun struct {
		Total   int    `db:"total_count"`
		Success int    `db:"success_count"`
		Already int    `db:"already_count"`
		Skipped int    `db:"skipped_count"`
		Failed  int    `db:"failed_count"`
		Summary string `db:"summary_json"`
	}
	if err := store.Read.Get(&gotRun, `SELECT total_count, success_count, already_count, skipped_count, failed_count, summary_json
		FROM TF_sign_runs WHERE id=?`, runID); err != nil {
		t.Fatal(err)
	}
	if gotRun.Total != 6 || gotRun.Success != 2 || gotRun.Already != 0 || gotRun.Skipped != 3 || gotRun.Failed != 1 {
		t.Fatalf("运行计数不正确: %+v", gotRun)
	}
	if !strings.Contains(gotRun.Summary, `"skipped":3`) {
		t.Fatalf("运行摘要缺少 skipped: %s", gotRun.Summary)
	}
}

func TestLiveJSONCodeMissingIsFailure(t *testing.T) {
	if got := liveJSONCode(&sign.Response{JSON: map[string]any{}}); got != -1 {
		t.Fatalf("缺少 code 应视为失败，实际 %d", got)
	}
	if got := liveJSONCode(&sign.Response{JSON: map[string]any{"code": 0}}); got != 0 {
		t.Fatalf("显式 code=0 应视为成功，实际 %d", got)
	}
}

func TestLiveSettingsAndDuration(t *testing.T) {
	settings := map[string]any{
		"live_heartbeat_count":     float64(123),
		"live_max_rooms":           float64(7),
		"live_max_failures":        float64(3),
		"live_skip_level_20_medal": true,
	}
	if got := liveTargetHeartbeats(settings); got != 123 {
		t.Fatalf("心跳数应读取 live_heartbeat_count，实际 %d", got)
	}
	if got := liveTargetHeartbeats(map[string]any{"live_target_heartbeats": "42"}); got != 42 {
		t.Fatalf("应兼容旧 live_target_heartbeats，实际 %d", got)
	}
	if got := liveMaxRooms(settings); got != 5 {
		t.Fatalf("直播房间数应按源项目封顶 5，实际 %d", got)
	}
	if got := liveMaxFailures(settings); got != 3 {
		t.Fatalf("失败阈值错误: %d", got)
	}
	if got := liveSessionDuration(5, 70); got < 5*time.Hour {
		t.Fatalf("默认 5 房间 x70 次心跳的会话时长过短: %s", got)
	}
	if got := liveSessionDuration(100, 180); got != liveMaxDuration {
		t.Fatalf("会话时长应封顶 %s，实际 %s", liveMaxDuration, got)
	}
	if got := liveSessionDuration(1, 1); got != liveMinDuration {
		t.Fatalf("会话时长应有下限 %s，实际 %s", liveMinDuration, got)
	}
}

func TestLiveRetryRetriesTransientButNotCredentialFailure(t *testing.T) {
	svc := &LiveService{}
	attempts := 0
	err := svc.withRetry(context.Background(), 3, func() error {
		attempts++
		if attempts < 3 {
			return sign.Fail("UPSTREAM_REQUEST_FAILED", "temporary", 502)
		}
		return nil
	})
	if err != nil || attempts != 3 {
		t.Fatalf("瞬时失败应重试到成功: err=%v attempts=%d", err, attempts)
	}
	attempts = 0
	err = svc.withRetry(context.Background(), 5, func() error {
		attempts++
		return sign.Fail("PLUGIN_CREDENTIAL_EXPIRED", "expired", 422)
	})
	if err == nil || attempts != 1 {
		t.Fatalf("凭据失效不应重试: err=%v attempts=%d", err, attempts)
	}
}

func TestRequeueFailedTodayHasNoTimeGate(t *testing.T) {
	store := newTestStore(t)
	userID := insertTestUser(t, store)
	accountID := insertTestAccount(t, store, userID)
	taskID := insertTestTask(t, store, userID, accountID, "tieba-failed", QueueDefault)
	now := database.Now()
	if _, err := store.Write.Exec(`UPDATE TF_sign_tasks SET status='failed', schedule_date=?,
		last_error_code='UPSTREAM_REQUEST_FAILED', last_error_message='上游请求失败', attempts=2, max_attempts=24,
		finished_at=? WHERE id=?`, now[:10], now, taskID); err != nil {
		t.Fatal(err)
	}
	svc := &TaskService{store: store}
	if n := svc.RequeueFailedToday(10); n != 1 {
		t.Fatalf("贴吧失败任务应随时进入补签队列，实际 %d", n)
	}
	var status, code string
	if err := store.Read.Get(&status, `SELECT status FROM TF_sign_tasks WHERE id=?`, taskID); err != nil {
		t.Fatal(err)
	}
	if err := store.Read.Get(&code, `SELECT last_error_code FROM TF_sign_tasks WHERE id=?`, taskID); err != nil {
		t.Fatal(err)
	}
	if status != "retrying" || code != "UPSTREAM_REQUEST_FAILED" {
		t.Fatalf("补签状态不正确: status=%s code=%s", status, code)
	}
}

func TestMergeTaskStatusKeepsFailuresVisible(t *testing.T) {
	counts := map[string]int{"total": 5, "success": 0, "already": 0, "skipped": 0, "failed": 5}
	if got := mergeTaskStatus("succeeded", counts, true); got != "failed" {
		t.Fatalf("仍有失败且无成功时应为 failed，实际 %s", got)
	}
	counts["success"] = 1
	if got := mergeTaskStatus("succeeded", counts, true); got != "partial" {
		t.Fatalf("仍有失败但有成功时应为 partial，实际 %s", got)
	}
	if got := mergeTaskStatus("succeeded", counts, false); got != "succeeded" {
		t.Fatalf("非补签叠加不应改写状态，实际 %s", got)
	}
}

func TestCredentialFailureFromRecords(t *testing.T) {
	code, _ := credentialFailureFromRecords([]sign.Record{
		{Status: "succeeded"},
		{Status: "failed", Code: "PLUGIN_CREDENTIAL_EXPIRED", Message: "expired"},
	})
	if code != "PLUGIN_CREDENTIAL_EXPIRED" {
		t.Fatalf("应识别凭据失效记录，实际 %q", code)
	}
	if code, _ := credentialFailureFromRecords([]sign.Record{{Status: "failed", Code: "X"}}); code != "" {
		t.Fatalf("普通失败不应识别为凭据失效: %q", code)
	}
}

func TestRecoverStaleIncludesLiveTasks(t *testing.T) {
	store := newTestStore(t)
	userID := insertTestUser(t, store)
	accountID := insertTestAccount(t, store, userID)
	now := database.Now()
	old := database.Ts(time.Now().Add(-2 * time.Hour))
	if _, err := store.Write.Exec(`INSERT INTO TF_sign_tasks
		(task_no, user_id, account_id, plugin_code, queue_name, action, trigger_type, status,
		 attempts, max_attempts, locked_at, created_at, updated_at)
		VALUES('live-stale', ?, ?, 'bilibili', 'bilibili_live', 'live_fans_medal', 'schedule', 'running', 1, 24, ?, ?, ?)`,
		userID, accountID, old, now, now); err != nil {
		t.Fatal(err)
	}

	svc := &TaskService{store: store}
	if n := svc.RecoverStale(300, 10); n != 1 {
		t.Fatalf("应回收 1 个过期直播任务，实际 %d", n)
	}
	var status string
	if err := store.Read.Get(&status, `SELECT status FROM TF_sign_tasks WHERE task_no='live-stale'`); err != nil {
		t.Fatal(err)
	}
	if status != "retrying" {
		t.Fatalf("过期直播任务应回到 retrying，实际 %q", status)
	}
}

func TestValidateSettingsRequiresFixedTime(t *testing.T) {
	if err := validateSettings("tieba", map[string]any{"schedule_mode": "fixed"}); err == nil {
		t.Fatal("fixed 模式缺少 schedule_time 时应校验失败")
	}
	if err := validateSettings("tieba", map[string]any{"schedule_mode": "fixed", "schedule_time": "07:30"}); err != nil {
		t.Fatalf("合法 fixed 计划不应报错: %v", err)
	}
	if err := validateSettings("tieba", map[string]any{"schedule_mode": "auto"}); err != nil {
		t.Fatalf("auto 模式不需要 schedule_time: %v", err)
	}
}

func TestDeleteAccountCancelsPendingTasks(t *testing.T) {
	store := newTestStore(t)
	userID := insertTestUser(t, store)
	accountID := insertTestAccount(t, store, userID)
	insertTestTask(t, store, userID, accountID, "account-delete-task", QueueDefault)

	svc := &AccountService{store: store}
	if err := svc.Delete(userID, accountID); err != nil {
		t.Fatalf("删除账号失败: %v", err)
	}
	var status string
	if err := store.Read.Get(&status, `SELECT status FROM TF_sign_tasks WHERE task_no='account-delete-task'`); err != nil {
		t.Fatal(err)
	}
	if status != "cancelled" {
		t.Fatalf("删除账号后待执行任务应取消，实际 %q", status)
	}
}

func TestPageResultReportsActualOffset(t *testing.T) {
	out := pageResult([]map[string]any{}, 100, 2, 20, 30)
	if out["offset"] != 30 {
		t.Fatalf("分页 offset 应为 30，实际 %v", out["offset"])
	}
	if out["page"] != 2 {
		t.Fatalf("分页 page 应为 2，实际 %v", out["page"])
	}
}

type failingPlugin struct{}

func (failingPlugin) Metadata() sign.Metadata { return sign.Metadata{Code: "tieba", Name: "tieba"} }
func (failingPlugin) CredentialRules() []sign.CredentialRule {
	return []sign.CredentialRule{{Key: "bduss", Required: true}}
}
func (failingPlugin) SupportedActions() []string { return []string{"daily_sign"} }
func (failingPlugin) ValidateAccount(context.Context, map[string]any) (*sign.Profile, error) {
	return nil, sign.Fail("PLUGIN_CREDENTIAL_INVALID", "凭据无效", 422)
}
func (failingPlugin) Execute(context.Context, *sign.Context) (*sign.Result, error) {
	return nil, nil
}

type refreshingPlugin struct{}

func (refreshingPlugin) Metadata() sign.Metadata { return sign.Metadata{Code: "tieba", Name: "tieba"} }
func (refreshingPlugin) CredentialRules() []sign.CredentialRule {
	return []sign.CredentialRule{{Key: "bduss", Required: true}}
}
func (refreshingPlugin) SupportedActions() []string { return []string{"daily_sign"} }
func (refreshingPlugin) ValidateAccount(ctx context.Context, creds map[string]any) (*sign.Profile, error) {
	profile, _, err := (refreshingPlugin{}).ValidateAccountWithRefresh(ctx, creds)
	return profile, err
}
func (refreshingPlugin) ValidateAccountWithRefresh(context.Context, map[string]any) (*sign.Profile, map[string]any, error) {
	return &sign.Profile{ExternalID: "ext-1", DisplayName: "刷新账号"}, map[string]any{"access_token": "refreshed-token"}, nil
}
func (refreshingPlugin) Execute(context.Context, *sign.Context) (*sign.Result, error) {
	return nil, nil
}

func TestAccountUpdateIsAtomicOnCredentialFailure(t *testing.T) {
	store := newTestStore(t)
	userID := insertTestUser(t, store)
	accountID := insertTestAccount(t, store, userID)
	svc := &AccountService{store: store, registry: sign.NewRegistry(failingPlugin{})}

	_, err := svc.Update(context.Background(), userID, accountID, map[string]any{
		"display_name": "new-name",
		"status":       "disabled",
		"settings":     map[string]any{"schedule_mode": "auto"},
		"credentials":  map[string]any{"bduss": "anything"},
	})
	if err == nil {
		t.Fatal("凭据校验失败时应返回错误")
	}

	var row struct {
		DisplayName string  `db:"display_name"`
		Status      string  `db:"status"`
		Settings    *string `db:"settings_json"`
	}
	if err := store.Read.Get(&row, `SELECT display_name, status, settings_json FROM TF_plugin_accounts WHERE id=?`, accountID); err != nil {
		t.Fatal(err)
	}
	if row.DisplayName != "" || row.Status != "active" || row.Settings != nil {
		t.Fatalf("凭据失败时不应部分写入: %#v", row)
	}
}

func TestCreatePersistsRefreshedCredentials(t *testing.T) {
	store := newTestStore(t)
	userID := insertTestUser(t, store)
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{8}, 32))
	cfg := &config.Config{AppKey: "base64:" + key, FingerprintKey: "fp", CredentialKeyVersion: 1}
	svc := NewAccount(store, cfg, nil, sign.NewRegistry(refreshingPlugin{}))

	out, err := svc.Create(context.Background(), userID, map[string]any{
		"plugin_code": "tieba",
		"credentials": map[string]any{"bduss": "raw"},
	})
	if err != nil {
		t.Fatalf("创建账号失败: %v", err)
	}
	accountID, _ := out["id"].(int64)
	creds, err := svc.DecryptedCredential(&model.PluginAccount{ID: accountID, PluginCode: "tieba"})
	if err != nil {
		t.Fatal(err)
	}
	if creds["access_token"] != "refreshed-token" {
		t.Fatalf("刷新后的令牌应写入凭据，实际 %#v", creds)
	}
}

func TestRetryPreservesTiebaRetryScope(t *testing.T) {
	store := newTestStore(t)
	userID := insertTestUser(t, store)
	accountID := insertTestAccount(t, store, userID)
	now := database.Now()
	if _, err := store.Write.Exec(`INSERT INTO TF_sign_tasks
		(task_no, user_id, account_id, plugin_code, queue_name, action, trigger_type, schedule_date, status,
		 attempts, max_attempts, finished_at, last_error_code, last_error_message, created_at, updated_at)
		VALUES('retry-task', ?, ?, 'tieba', 'default', 'daily_sign', 'schedule', ?, 'failed', 1, 24, ?, ?, ?, ?, ?)`,
		userID, accountID, now[:10], now, "UPSTREAM_REQUEST_FAILED", "boom", now, now); err != nil {
		t.Fatal(err)
	}

	svc := &TaskService{store: store}
	if _, err := svc.Retry(userID, "retry-task"); err != nil {
		t.Fatalf("重试失败: %v", err)
	}
	var row struct {
		Status     string  `db:"status"`
		FinishedAt *string `db:"finished_at"`
		ErrorCode  *string `db:"last_error_code"`
		ErrorMsg   *string `db:"last_error_message"`
	}
	if err := store.Read.Get(&row, `SELECT status, finished_at, last_error_code, last_error_message
		FROM TF_sign_tasks WHERE task_no='retry-task'`); err != nil {
		t.Fatal(err)
	}
	if row.Status != "pending" || row.FinishedAt != nil {
		t.Fatalf("重试应回到待执行并清空完成时间: %#v", row)
	}
	if row.ErrorCode == nil || *row.ErrorCode != "UPSTREAM_REQUEST_FAILED" || row.ErrorMsg == nil {
		t.Fatalf("贴吧手动重试应保留上次上游失败码，以便只补失败贴吧: %#v", row)
	}
}

func TestUserSearchEscapesWildcards(t *testing.T) {
	store := newTestStore(t)
	now := database.Now()
	for _, name := range []string{"100%user", "100xuser"} {
		if _, err := store.Write.Exec(`INSERT INTO TF_users(username, username_norm, role, status, created_at, updated_at)
			VALUES(?, ?, 'user', 'active', ?, ?)`, name, NormalizeIdentity(name), now, now); err != nil {
			t.Fatal(err)
		}
	}

	svc := &AdminService{store: store}
	out, err := svc.Users(map[string]any{"keyword": "100%"})
	if err != nil {
		t.Fatal(err)
	}
	if total, _ := out["total"].(int); total != 1 {
		t.Fatalf("百分号应按字面量匹配，实际命中 %d 条", total)
	}
}

func TestDailySummaryQueuesOncePerDay(t *testing.T) {
	store := newTestStore(t)
	userID := insertTestUser(t, store)
	accountID := insertTestAccount(t, store, userID)
	insertTestTask(t, store, userID, accountID, "daily-summary-task", QueueDefault)
	if _, err := store.Write.Exec(`UPDATE TF_users SET email='u1@example.com', email_norm='u1@example.com',
		daily_sign_email=1 WHERE id=?`, userID); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	settings := NewSettings(store, cfg)
	if _, err := settings.Update("mail", map[string]any{
		"enabled": true, "daily_summary_hour": time.Now().Hour(),
	}, userID); err != nil {
		t.Fatal(err)
	}
	mail := NewMail(store, cfg, settings, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if n := mail.SendDailySummaries(); n != 1 {
		t.Fatalf("首次应排队一封汇总邮件，实际 %d", n)
	}
	if n := mail.SendDailySummaries(); n != 0 {
		t.Fatalf("同一天不应重复排队，实际 %d", n)
	}
	var tasks, events int
	if err := store.Read.Get(&tasks, `SELECT COUNT(1) FROM TF_mail_tasks WHERE template_code='daily_sign_summary'`); err != nil {
		t.Fatal(err)
	}
	if err := store.Read.Get(&events, `SELECT COUNT(1) FROM TF_notification_events WHERE event_type='daily_sign_summary'`); err != nil {
		t.Fatal(err)
	}
	if tasks != 1 || events != 1 {
		t.Fatalf("汇总任务与事件应各有一条，实际 tasks=%d events=%d", tasks, events)
	}
}

func TestAuditRecordKeepsRequestID(t *testing.T) {
	store := newTestStore(t)
	audit := NewAudit(store)
	audit.Record(1, "test.action", "test", "1", nil, "req-123")
	var requestID *string
	if err := store.Read.Get(&requestID, `SELECT request_id FROM TF_audit_logs WHERE action='test.action'`); err != nil {
		t.Fatal(err)
	}
	if requestID == nil || *requestID != "req-123" {
		t.Fatalf("审计请求 ID 未保存: %#v", requestID)
	}
}

func TestMailBodyForStorageKeepsTextOnlyBody(t *testing.T) {
	body := mailBodyForStorage("", "第一行\n<script>alert(1)</script>")
	if body == "" {
		t.Fatal("纯文本邮件也必须生成可发送的正文")
	}
	if !strings.Contains(body, "第一行") || strings.Contains(body, "<script>") {
		t.Fatalf("纯文本正文应被保留并转义，实际 %q", body)
	}
	if got := mailBodyForStorage("<b>hi</b>", "ignored"); got != "<b>hi</b>" {
		t.Fatalf("HTML 正文应原样保留，实际 %q", got)
	}
}

func TestAdminDisableRevokesSessions(t *testing.T) {
	store := newTestStore(t)
	userID := insertTestUser(t, store)
	now := database.Now()
	if _, err := store.Write.Exec(`INSERT INTO TF_sessions(user_id, token_hash, expires_at, created_at)
		VALUES(?, 'token-1', ?, ?)`, userID, database.Ts(time.Now().Add(time.Hour)), now); err != nil {
		t.Fatal(err)
	}
	svc := NewAdmin(store, &config.Config{}, nil, nil, nil, NewAudit(store), nil, nil, nil)
	if _, err := svc.UpdateUser(userID, map[string]any{"status": "disabled"}, 999); err != nil {
		t.Fatalf("停用用户失败: %v", err)
	}
	var revoked *string
	if err := store.Read.Get(&revoked, `SELECT revoked_at FROM TF_sessions WHERE user_id=?`, userID); err != nil {
		t.Fatal(err)
	}
	if revoked == nil {
		t.Fatal("停用用户后应撤销现有会话")
	}
}

func TestRevokeUserSessionsReturnsCount(t *testing.T) {
	store := newTestStore(t)
	userID := insertTestUser(t, store)
	now := database.Now()
	for _, token := range []string{"t1", "t2"} {
		if _, err := store.Write.Exec(`INSERT INTO TF_sessions(user_id, token_hash, expires_at, created_at)
			VALUES(?, ?, ?, ?)`, userID, token, database.Ts(time.Now().Add(time.Hour)), now); err != nil {
			t.Fatal(err)
		}
	}
	auth := NewAuth(store, &config.Config{}, nil, nil)
	n, err := auth.RevokeUserSessions(userID)
	if err != nil || n != 2 {
		t.Fatalf("应返回撤销数量 2，实际 %d, %v", n, err)
	}
}

func insertTestAdmin(t *testing.T, store *database.Store, name string) int64 {
	t.Helper()
	now := database.Now()
	res, err := store.Write.Exec(`INSERT INTO TF_users(username, username_norm, role, status, created_at, updated_at)
		VALUES(?, ?, 'admin', 'active', ?, ?)`, name, NormalizeIdentity(name), now, now)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	return id
}

func TestCannotDemoteLastActiveAdmin(t *testing.T) {
	store := newTestStore(t)
	first := insertTestAdmin(t, store, "admin-one")
	second := insertTestAdmin(t, store, "admin-two")
	svc := NewAdmin(store, &config.Config{}, nil, nil, nil, NewAudit(store), nil, nil, nil)

	if _, err := svc.UpdateUser(first, map[string]any{"role": "user"}, second); err != nil {
		t.Fatalf("降级非最后一个管理员应成功: %v", err)
	}
	if _, err := svc.UpdateUser(second, map[string]any{"role": "user"}, first); err == nil {
		t.Fatal("不能降级最后一个活跃管理员")
	}
	var role, status string
	if err := store.Read.Get(&role, `SELECT role FROM TF_users WHERE id=?`, second); err != nil {
		t.Fatal(err)
	}
	if err := store.Read.Get(&status, `SELECT status FROM TF_users WHERE id=?`, second); err != nil {
		t.Fatal(err)
	}
	if role != "admin" || status != "active" {
		t.Fatalf("最后一个管理员应保持 admin/active，实际 %s/%s", role, status)
	}
}

func TestPublicSiteReportsMailEnabled(t *testing.T) {
	store := newTestStore(t)
	settings := NewSettings(store, &config.Config{})
	if _, err := settings.Update("mail", map[string]any{"enabled": true}, 0); err != nil {
		t.Fatalf("启用邮件失败: %v", err)
	}
	site := settings.PublicSite()
	if site["mail_enabled"] != true {
		t.Fatalf("PublicSite 应输出 mail_enabled，实际 %v", site["mail_enabled"])
	}
	if offset, _ := site["timezone_offset"].(string); offset == "" {
		t.Fatal("PublicSite 应输出 timezone_offset")
	}
	if today, _ := site["today"].(string); today == "" {
		t.Fatal("PublicSite 应输出 today")
	}
}

func TestLiveDeviceUsesPureUUID(t *testing.T) {
	device, uuid := liveDevice(map[string]any{"live_buvid": "buvid-test"})
	var decoded []string
	if err := json.Unmarshal([]byte(device), &decoded); err != nil {
		t.Fatalf("device 不是合法 JSON: %v", err)
	}
	if len(decoded) != 2 || decoded[0] != "buvid-test" || decoded[1] != uuid {
		t.Fatalf("device 内容错误: %s / uuid=%s", device, uuid)
	}
	if strings.Contains(uuid, "[") || strings.Contains(uuid, `"`) || len(uuid) != 36 {
		t.Fatalf("uuid 应为纯 UUID，实际 %q", uuid)
	}
	if uuid[14] != '4' {
		t.Fatalf("uuid 应为 v4，实际 %q", uuid)
	}
}

func TestLiveRuntimeCookies(t *testing.T) {
	resp := &sign.Response{Header: http.Header{
		"Set-Cookie": {
			"LIVE_BUVID=A1B2C3; Path=/; Domain=live.bilibili.com",
			"buvid3=xyz; Path=/",
			"buvid4=abc; Path=/",
		},
	}}
	patch := liveRuntimeCookies(resp)
	if patch["live_buvid"] != "A1B2C3" || patch["buvid3"] != "xyz" || patch["buvid4"] != "abc" {
		t.Fatalf("Cookie 解析错误: %#v", patch)
	}
}

func TestLiveRoomIDFromLink(t *testing.T) {
	cases := map[string]int{
		"https://live.bilibili.com/12345":           12345,
		"https://live.bilibili.com/12345?from=room": 12345,
		"https://space.bilibili.com/12345":          0,
		"":                                          0,
	}
	for link, want := range cases {
		if got := liveRoomIDFromLink(link); got != want {
			t.Fatalf("link %q 房间号错误: got %d want %d", link, got, want)
		}
	}
}

type liveRoundTripFunc func(*http.Request) (*http.Response, error)

func (f liveRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestLiveHeartbeatUsesPureUUIDAndRefreshesParams(t *testing.T) {
	var gotForm url.Values
	httpClient := sign.NewHTTPWithPrivateEndpoints()
	httpClient.Client.Transport = liveRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		body, _ := io.ReadAll(r.Body)
		gotForm, _ = url.ParseQuery(string(body))
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(`{"code":0,"data":{"secret_key":"new-key","secret_rule":[0],"timestamp":123456,"heartbeat_interval":30}}`)),
			Request:    r,
		}, nil
	})
	svc := &LiveService{http: httpClient, signer: plugins.LiveHeartbeatSigner{}}
	params := &roomHeartbeatParams{SecretKey: "old-key", Timestamp: 1, Interval: 60}
	room := liveMedal{RoomID: 10, ParentArea: 2, AreaID: 3}
	creds := map[string]any{"live_buvid": "buvid-test", "bili_jct": "csrf-test"}
	device := `["buvid-test","11111111-1111-4111-8111-111111111111"]`
	next, err := svc.heartbeat(context.Background(), creds, room, params, device, "11111111-1111-4111-8111-111111111111", 7)
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(gotForm.Get("s")), &payload); err != nil {
		t.Fatalf("空签名规则下 s 应为原始 JSON: %v", err)
	}
	if payload["uuid"] != "11111111-1111-4111-8111-111111111111" {
		t.Fatalf("payload uuid 错误: %#v", payload["uuid"])
	}
	if payload["buvid"] != "buvid-test" || payload["seq_id"] != float64(7) {
		t.Fatalf("payload 字段错误: %#v", payload)
	}
	if gotForm.Get("device") != device {
		t.Fatalf("表单 device 错误: %s", gotForm.Get("device"))
	}
	if gotForm.Get("id") != "[2,3,7,10]" {
		t.Fatalf("表单 id 序号错误: %s", gotForm.Get("id"))
	}
	if next.SecretKey != "new-key" || next.Timestamp != 123456 || next.Interval != 45 {
		t.Fatalf("心跳参数未按响应刷新: %#v", next)
	}
}

func TestLiveDiscoverUsesMedalInfo(t *testing.T) {
	httpClient := sign.NewHTTPWithPrivateEndpoints()
	httpClient.Client.Transport = liveRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(`{"code":0,"data":{"list":[{"live_status":1,"target_name":"主播","medal_info":{"target_id":88,"level":12,"medal_name":"粉丝牌"}},{"live_status":0,"medal_info":{"target_id":99,"level":20,"medal_name":"离线"}}]}}`)),
			Request:    r,
		}, nil
	})
	svc := &LiveService{http: httpClient}
	medals, err := svc.discover(context.Background(), map[string]any{"dede_user_id": "1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(medals) != 1 || medals[0].RUID != 88 || medals[0].MedalName != "粉丝牌" || medals[0].MedalLevel != 12 {
		t.Fatalf("medal_info 解析错误: %#v", medals)
	}
	if medals[0].RoomID != 88 || !medals[0].ResolveByUID {
		t.Fatalf("缺少房间号时应按 UID 解析: %#v", medals[0])
	}
}

func TestLiveHeartbeatSignsPHPOrderedPayload(t *testing.T) {
	var gotForm url.Values
	httpClient := sign.NewHTTPWithPrivateEndpoints()
	httpClient.Client.Transport = liveRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		body, _ := io.ReadAll(r.Body)
		gotForm, _ = url.ParseQuery(string(body))
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(`{"code":0,"data":{}}`)),
			Request:    r,
		}, nil
	})
	svc := &LiveService{http: httpClient, signer: plugins.LiveHeartbeatSigner{}}
	params := &roomHeartbeatParams{SecretKey: "test-key", SecretRule: []int{0}, Timestamp: 1, Interval: 60}
	room := liveMedal{RoomID: 10, ParentArea: 2, AreaID: 3}
	creds := map[string]any{"live_buvid": "buvid-test", "bili_jct": "csrf-test"}
	if _, err := svc.heartbeat(context.Background(), creds, room, params, "device", "uuid-test", 7); err != nil {
		t.Fatal(err)
	}
	expected := `{"platform":"web","parent_id":2,"area_id":3,"seq_id":7,"room_id":10,"buvid":"buvid-test","uuid":"uuid-test","ets":1,"time":60,"ts":` + gotForm.Get("ts") + `}`
	expectedSign, err := (plugins.LiveHeartbeatSigner{}).Sign(expected, []int{0}, "test-key")
	if err != nil {
		t.Fatal(err)
	}
	if gotForm.Get("s") != expectedSign {
		t.Fatalf("心跳签名未按 PHP 字段顺序计算\nwant %s\ngot  %s", expectedSign, gotForm.Get("s"))
	}
}

func TestMailDeleteRecordGuardsAndCascade(t *testing.T) {
	store := newTestStore(t)
	svc := &MailService{store: store}

	if err := svc.DeleteRecord(999999); err == nil {
		t.Fatal("不存在的记录应返回错误")
	}
	taskID := insertMailTask(t, store, "mail-del-task", "running")
	sendingID := insertMailRecord(t, store, taskID, "sending", 0, database.Now())
	if err := svc.DeleteRecord(sendingID); err == nil {
		t.Fatal("发送中的记录应禁止删除")
	}
	// 把发送中记录改成已发送，再补一条已发送记录，共 3 条；删一条后应回填计数为 2。
	if _, err := store.Write.Exec(`UPDATE TF_mail_records SET status='sent' WHERE id=?`, sendingID); err != nil {
		t.Fatal(err)
	}
	insertMailRecord(t, store, taskID, "sent", 1, database.Now())
	secondID := insertMailRecord(t, store, taskID, "sent", 2, database.Now())
	if err := svc.DeleteRecord(secondID); err != nil {
		t.Fatalf("删除失败: %v", err)
	}
	var total, success int
	if err := store.Read.Get(&total, `SELECT total_count FROM TF_mail_tasks WHERE id=?`, taskID); err != nil {
		t.Fatal(err)
	}
	if err := store.Read.Get(&success, `SELECT success_count FROM TF_mail_tasks WHERE id=?`, taskID); err != nil {
		t.Fatal(err)
	}
	if total != 2 || success != 2 {
		t.Fatalf("任务计数未回填，total=%d success=%d", total, success)
	}
}

func TestMailDeleteLastRecordRemovesTaskAndUnlinksEvent(t *testing.T) {
	store := newTestStore(t)
	userID := insertTestUser(t, store)
	svc := &MailService{store: store}
	taskID := insertMailTask(t, store, "mail-del-last", "succeeded")
	recID := insertMailRecord(t, store, taskID, "sent", 1, database.Now())
	now := database.Now()
	if _, err := store.Write.Exec(`INSERT INTO TF_notification_events(user_id, mail_task_id, event_type, event_key, status, created_at, updated_at)
		VALUES(?, ?, 'mail', 'evt-1', 'sent', ?, ?)`, userID, taskID, now, now); err != nil {
		t.Fatal(err)
	}
	if err := svc.DeleteRecord(recID); err != nil {
		t.Fatalf("删除失败: %v", err)
	}
	var taskCount int
	if err := store.Read.Get(&taskCount, `SELECT COUNT(1) FROM TF_mail_tasks WHERE id=?`, taskID); err != nil {
		t.Fatal(err)
	}
	if taskCount != 0 {
		t.Fatalf("删空记录后任务应删除，实际剩 %d", taskCount)
	}
	var evStatus string
	var evTask *int64
	if err := store.Read.QueryRowx(`SELECT status, mail_task_id FROM TF_notification_events WHERE event_key='evt-1'`).Scan(&evStatus, &evTask); err != nil {
		t.Fatal(err)
	}
	if evStatus != "deleted" || evTask != nil {
		t.Fatalf("通知事件应标记 deleted 且解绑任务，实际 status=%q task=%v", evStatus, evTask)
	}
}

func TestCredentialFingerprintSpecialCase(t *testing.T) {
	svc := &AccountService{cfg: &config.Config{FingerprintKey: "fp-secret"}}
	fpA, err := svc.credentialFingerprint("sport", map[string]any{"username": "13800138000", "password": "x"})
	if err != nil {
		t.Fatal(err)
	}
	fpB, _ := svc.credentialFingerprint("sport", map[string]any{"username": "13800138000", "password": "different"})
	if fpA != fpB {
		t.Fatal("sport 指纹应仅依赖用户名（密码不同不应改变指纹）")
	}
	want, _ := secure.Fingerprint("fp-secret", map[string]any{"plugin_code": "sport", "username": "+8613800138000"})
	if fpA != want {
		t.Fatalf("sport 手机号应补 +86，得到 %s 期望 %s", fpA, want)
	}
	fullA, _ := svc.credentialFingerprint("tieba", map[string]any{"username": "u", "password": "a"})
	fullB, _ := svc.credentialFingerprint("tieba", map[string]any{"username": "u", "password": "b"})
	if fullA == fullB {
		t.Fatal("非特例插件指纹应包含完整凭据（密码不同应改变指纹）")
	}
}

func TestRecomputeCredentialFingerprintsMigratesLegacy(t *testing.T) {
	store := newTestStore(t)
	userID := insertTestUser(t, store)
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	cfg := &config.Config{AppKey: "base64:" + key, FingerprintKey: "fp-secret", CredentialKeyVersion: 1}
	svc := NewAccount(store, cfg, nil, sign.NewRegistry(refreshingPlugin{}))
	now := database.Now()
	res, err := store.Write.Exec(`INSERT INTO TF_plugin_accounts(user_id, plugin_code, status, created_at, updated_at)
		VALUES(?, 'sport', 'active', ?, ?)`, userID, now, now)
	if err != nil {
		t.Fatal(err)
	}
	accountID, _ := res.LastInsertId()
	creds := map[string]any{"username": "13800138000", "password": "p"}
	tx, err := store.Write.Beginx()
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.writeCredential(tx, "sport", accountID, creds); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	// 模拟旧算法：指纹基于完整凭据
	legacy, _ := secure.Fingerprint("fp-secret", creds)
	if _, err := store.Write.Exec(`UPDATE TF_plugin_credentials SET fingerprint=? WHERE account_id=?`, legacy, accountID); err != nil {
		t.Fatal(err)
	}
	updated, err := svc.RecomputeCredentialFingerprints()
	if err != nil {
		t.Fatal(err)
	}
	if updated != 1 {
		t.Fatalf("应迁移 1 条指纹，实际 %d", updated)
	}
	var fp string
	if err := store.Read.Get(&fp, `SELECT fingerprint FROM TF_plugin_credentials WHERE account_id=?`, accountID); err != nil {
		t.Fatal(err)
	}
	want, _ := secure.Fingerprint("fp-secret", map[string]any{"plugin_code": "sport", "username": "+8613800138000"})
	if fp != want {
		t.Fatalf("迁移后指纹不正确: got %s want %s", fp, want)
	}
	again, err := svc.RecomputeCredentialFingerprints()
	if err != nil || again != 0 {
		t.Fatalf("重复执行应幂等（0 条），实际 updated=%d err=%v", again, err)
	}
}

func TestFingerprintMigrationRunsAfterRecompute(t *testing.T) {
	store := newTestStore(t)
	userID := insertTestUser(t, store)
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	cfg := &config.Config{AppKey: "base64:" + key, FingerprintKey: "fp-secret", CredentialKeyVersion: 1}
	svc := NewAccount(store, cfg, nil, sign.NewRegistry(refreshingPlugin{}))
	creds := map[string]any{"username": "13800138000", "password": "p"}
	accountIDs := make([]int64, 0, 2)
	for _, plugin := range []string{"sport", "cloud189"} {
		now := database.Now()
		res, err := store.Write.Exec(`INSERT INTO TF_plugin_accounts(user_id, plugin_code, status, created_at, updated_at)
			VALUES(?, ?, 'active', ?, ?)`, userID, plugin, now, now)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := res.LastInsertId()
		accountIDs = append(accountIDs, id)
		tx, err := store.Write.Beginx()
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.writeCredential(tx, plugin, id, creds); err != nil {
			_ = tx.Rollback()
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	// 还原旧库状态：非唯一索引、重复指纹、迁移版本尚未应用。
	if _, err := store.Write.Exec(`DROP INDEX idx_credential_fingerprint`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Write.Exec(`UPDATE TF_plugin_credentials SET fingerprint='legacy-same'`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Write.Exec(`CREATE INDEX idx_credential_fingerprint ON TF_plugin_credentials(fingerprint)`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Write.Exec(`DELETE FROM schema_migrations WHERE version = 4`); err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(context.Background()); err != nil {
		t.Fatalf("旧库升级不应在重算指纹前建唯一索引: %v", err)
	}
	updated, err := svc.RecomputeCredentialFingerprints()
	if err != nil {
		t.Fatalf("重算应成功: %v", err)
	}
	if updated != 2 {
		t.Fatalf("应重算 2 条指纹，实际 %d", updated)
	}
	var indexSQL string
	if err := store.Read.Get(&indexSQL, `SELECT sql FROM sqlite_master WHERE type='index' AND name='idx_credential_fingerprint'`); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.ToUpper(indexSQL), "UNIQUE") {
		t.Fatalf("重算后应建立唯一索引: %s", indexSQL)
	}
	var count int
	if err := store.Read.Get(&count, `SELECT COUNT(DISTINCT fingerprint) FROM TF_plugin_credentials WHERE account_id IN (?,?)`, accountIDs[0], accountIDs[1]); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("不同插件账号的指纹应不同，实际 %d 个", count)
	}
}

func TestFingerprintRecomputeRejectsDuplicates(t *testing.T) {
	store := newTestStore(t)
	userID := insertTestUser(t, store)
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{11}, 32))
	cfg := &config.Config{AppKey: "base64:" + key, FingerprintKey: "fp-secret", CredentialKeyVersion: 1}
	svc := NewAccount(store, cfg, nil, sign.NewRegistry(refreshingPlugin{}))
	if _, err := store.Write.Exec(`DROP INDEX idx_credential_fingerprint`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Write.Exec(`CREATE INDEX idx_credential_fingerprint ON TF_plugin_credentials(fingerprint)`); err != nil {
		t.Fatal(err)
	}
	creds := map[string]any{"username": "13900139000", "password": "p"}
	for i := 0; i < 2; i++ {
		now := database.Now()
		res, err := store.Write.Exec(`INSERT INTO TF_plugin_accounts(user_id, plugin_code, status, created_at, updated_at)
			VALUES(?, 'sport', 'active', ?, ?)`, userID, now, now)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := res.LastInsertId()
		tx, err := store.Write.Beginx()
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.writeCredential(tx, "sport", id, creds); err != nil {
			_ = tx.Rollback()
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := svc.RecomputeCredentialFingerprints(); err == nil {
		t.Fatal("重算后存在重复指纹时必须失败并回滚")
	}
	var indexSQL string
	if err := store.Read.Get(&indexSQL, `SELECT sql FROM sqlite_master WHERE type='index' AND name='idx_credential_fingerprint'`); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToUpper(indexSQL), "UNIQUE") {
		t.Fatalf("失败的迁移不应留下唯一索引: %s", indexSQL)
	}
}

func TestCredentialDecryptFallsBackToKeyHistory(t *testing.T) {
	store := newTestStore(t)
	userID := insertTestUser(t, store)
	accountID := insertTestAccount(t, store, userID)
	key1 := bytes.Repeat([]byte{21}, 32)
	key2 := bytes.Repeat([]byte{22}, 32)
	cfg1 := &config.Config{AppKey: "base64:" + base64.StdEncoding.EncodeToString(key1), FingerprintKey: "fp-secret", CredentialKeyVersion: 1}
	svc1 := NewAccount(store, cfg1, nil, sign.NewRegistry(refreshingPlugin{}))
	tx, err := store.Write.Beginx()
	if err != nil {
		t.Fatal(err)
	}
	if err := svc1.writeCredential(tx, "tieba", accountID, map[string]any{"bduss": "old-secret"}); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	cfg2 := &config.Config{
		AppKey:         "base64:" + base64.StdEncoding.EncodeToString(key2),
		AppKeyHistory:  map[int]string{1: "base64:" + base64.StdEncoding.EncodeToString(key1)},
		FingerprintKey: "fp-secret", CredentialKeyVersion: 2,
	}
	svc2 := NewAccount(store, cfg2, nil, sign.NewRegistry(refreshingPlugin{}))
	acc := model.PluginAccount{ID: accountID, PluginCode: "tieba"}
	got, err := svc2.DecryptedCredential(&acc)
	if err != nil {
		t.Fatalf("旧密钥版本凭据应可解密: %v", err)
	}
	if str(got["bduss"]) != "old-secret" {
		t.Fatalf("解密内容不正确: %#v", got)
	}
}

func TestRecomputeCredentialFingerprintsHandlesAllCredentialTypes(t *testing.T) {
	store := newTestStore(t)
	userID := insertTestUser(t, store)
	accountID := insertTestAccount(t, store, userID)
	keyHex := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{23}, 32))
	cfg := &config.Config{AppKey: "base64:" + keyHex, FingerprintKey: "fp-secret", CredentialKeyVersion: 1}
	svc := NewAccount(store, cfg, nil, sign.NewRegistry(refreshingPlugin{}))
	key, err := secure.DecodeKey(cfg.AppKey)
	if err != nil {
		t.Fatal(err)
	}
	now := database.Now()
	for _, item := range []struct{ typ, bduss string }{{"cookie", "cookie-secret"}, {"token", "token-secret"}} {
		plain, _ := marshalNoEscape(map[string]any{"bduss": item.bduss})
		aad := fmt.Sprintf("tieba:%d:%s", accountID, item.typ)
		cipherText, nonce, err := secure.Seal(key, []byte(plain), []byte(aad))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.Write.Exec(`INSERT INTO TF_plugin_credentials
			(account_id, credential_type, payload_cipher, nonce, key_version, fingerprint, verified_at, created_at, updated_at)
			VALUES(?,?,?,?,1,?,?,?,?)`, accountID, item.typ, cipherText, nonce, "legacy-"+item.typ, now, now, now); err != nil {
			t.Fatal(err)
		}
	}
	updated, err := svc.RecomputeCredentialFingerprints()
	if err != nil {
		t.Fatalf("重算所有凭据类型失败: %v", err)
	}
	if updated != 2 {
		t.Fatalf("应同时重算 2 条凭据，实际 %d", updated)
	}
}

func TestCompleteTaskDoesNotOverwriteCancelledRun(t *testing.T) {
	store := newTestStore(t)
	userID := insertTestUser(t, store)
	accountID := insertTestAccount(t, store, userID)
	now := database.Now()
	res, err := store.Write.Exec(`INSERT INTO TF_sign_tasks
		(task_no, user_id, account_id, plugin_code, queue_name, action, trigger_type, schedule_date,
		 status, attempts, max_attempts, locked_by, locked_at, created_at, updated_at)
		VALUES('cancel-race', ?, ?, 'tieba', 'default', 'daily_sign', 'schedule', ?, 'running', 1, 24, 'worker-1', ?, ?, ?)`,
		userID, accountID, now[:10], now, now, now)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := res.LastInsertId()
	runRes, err := store.Write.Exec(`INSERT INTO TF_sign_runs
		(run_no, task_id, attempt_no, plugin_code, status, started_at, created_at)
		VALUES('run-cancel-race', ?, 1, 'tieba', 'running', ?, ?)`, taskID, now, now)
	if err != nil {
		t.Fatal(err)
	}
	runID, _ := runRes.LastInsertId()
	var task model.SignTask
	if err := store.Read.Get(&task, `SELECT * FROM TF_sign_tasks WHERE id=?`, taskID); err != nil {
		t.Fatal(err)
	}
	// 模拟取消请求在 worker 写回结果前把 task 更新为 cancelled。
	if _, err := store.Write.Exec(`UPDATE TF_sign_tasks SET status='cancelled', finished_at=?, locked_at=NULL, locked_by=NULL, updated_at=? WHERE id=?`,
		now, now, taskID); err != nil {
		t.Fatal(err)
	}
	svc := &TaskService{store: store, logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	svc.completeTask(&task, runID, nil, &sign.Result{}, time.Now(), &progressReporter{svc: svc, task: &task, runID: runID})
	var got struct {
		Status    string  `db:"status"`
		ErrorCode *string `db:"error_code"`
	}
	if err := store.Read.Get(&got, `SELECT status, error_code FROM TF_sign_runs WHERE id=?`, runID); err != nil {
		t.Fatal(err)
	}
	if got.Status != "cancelled" || got.ErrorCode == nil || *got.ErrorCode != "TASK_CANCELLED" {
		t.Fatalf("已取消任务的 run 不应被改成成功/失败: %+v", got)
	}
}
