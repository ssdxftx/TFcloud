package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"tfcloud/internal/database"
	"tfcloud/internal/model"
	"tfcloud/internal/plugins"
	"tfcloud/internal/secure"
	"tfcloud/internal/sign"
)

// LiveService 负责 B 站粉丝牌挂机（/xlive 心跳）。
// 与 PHP 版的多表状态机相比，这里用单个 goroutine 串行推进一次会话：
// 发现勋章 → 逐个进入直播间 → 按服务端下发间隔发心跳 → 收尾写记录。
// 会话与房间进度仍然落库，后台可观测，进程重启后由 worker 重新领取。
type LiveService struct {
	store    *database.Store
	accounts *AccountService
	tasks    *TaskService
	http     *sign.HTTP
	logger   *slog.Logger
	signer   plugins.LiveHeartbeatSigner
}

func NewLive(store *database.Store, accounts *AccountService, tasks *TaskService, logger *slog.Logger) *LiveService {
	return &LiveService{store: store, accounts: accounts, tasks: tasks, http: sign.NewHTTP(), logger: logger}
}

const (
	liveDefaultHeartbeats = 70
	liveDefaultMaxRooms   = 5
	liveDefaultFailures   = 5
	liveMinDuration       = 40 * time.Minute
	liveMaxDuration       = 24 * time.Hour
	liveHeartbeatInterval = 60 * time.Second
	liveRecoverIdle       = 10 * time.Minute
	liveRecoverFallback   = 15 * time.Minute
	liveUserAgent         = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 TF-Sign/1.0"
)

func liveTargetHeartbeats(settings map[string]any) int {
	target := asInt(settings["live_heartbeat_count"])
	if target <= 0 {
		target = asInt(settings["live_target_heartbeats"])
	}
	if target <= 0 {
		target = liveDefaultHeartbeats
	}
	return clampInt(target, 1, 180)
}

func liveMaxRooms(settings map[string]any) int {
	rooms := asInt(settings["live_max_rooms"])
	if rooms <= 0 {
		rooms = liveDefaultMaxRooms
	}
	return clampInt(rooms, 1, 5)
}

func liveMaxFailures(settings map[string]any) int {
	failures := asInt(settings["live_max_failures"])
	if failures <= 0 {
		failures = liveDefaultFailures
	}
	return clampInt(failures, 1, 20)
}

// liveSessionDuration 按「每房间目标心跳」估算会话时长，并设置上下限。
// 实际心跳间隔由服务端返回，60 秒是保守估算。
func liveSessionDuration(rooms, target int) time.Duration {
	if rooms < 1 {
		rooms = 1
	}
	if target < 1 {
		target = 1
	}
	duration := time.Duration(rooms*target)*liveHeartbeatInterval + 10*time.Minute
	if duration < liveMinDuration {
		duration = liveMinDuration
	}
	if duration > liveMaxDuration {
		duration = liveMaxDuration
	}
	return duration
}

func (s *LiveService) bilibiliCookie(creds map[string]any) string {
	parts := []string{
		"DedeUserID=" + sign.ValueString(creds["dede_user_id"]),
		"SESSDATA=" + sign.ValueString(creds["sessdata"]),
		"bili_jct=" + sign.ValueString(creds["bili_jct"]),
	}
	for _, key := range []string{"live_buvid", "buvid3", "buvid4", "dede_user_id_ckmd5"} {
		if v := strings.TrimSpace(sign.ValueString(creds[key])); v != "" {
			name := key
			switch key {
			case "live_buvid":
				name = "LIVE_BUVID"
			case "dede_user_id_ckmd5":
				name = "DedeUserID__ckMd5"
			}
			parts = append(parts, name+"="+v)
		}
	}
	return strings.Join(parts, "; ")
}

// ensureLiveBuvid 复刻源项目的直播 Cookie 引导：请求直播公告接口，
// 从 Set-Cookie 中补齐 LIVE_BUVID / buvid3 / buvid4 并回写账号凭据。
func (s *LiveService) ensureLiveBuvid(ctx context.Context, task *model.SignTask, creds map[string]any) error {
	if strings.TrimSpace(sign.ValueString(creds["live_buvid"])) != "" {
		return nil
	}
	resp, err := s.http.Get(ctx, "https://api.live.bilibili.com/news/v1/notice/recom?product=live", sign.RequestOptions{
		Cookie:  s.bilibiliCookie(creds),
		Referer: "https://live.bilibili.com/",
		Headers: map[string]string{"Origin": "https://live.bilibili.com", "User-Agent": liveUserAgent},
	})
	if err != nil {
		return err
	}
	if liveUpstreamUnavailable(resp) {
		return sign.Fail("UPSTREAM_REQUEST_FAILED", "获取直播 Cookie 失败：上游服务暂时不可用", 502)
	}
	if resp.JSON == nil {
		return sign.Fail("BILIBILI_RESPONSE_INVALID", "获取直播 Cookie 失败：响应格式错误", 502)
	}
	if code := liveJSONCode(resp); code == -101 {
		return sign.Fail("PLUGIN_CREDENTIAL_EXPIRED", "哔哩哔哩登录状态已经失效", 422)
	} else if code != 0 {
		return sign.Fail("BILIBILI_LIVE_COOKIE_FAILED", firstText(resp.JSON["message"], "获取直播 Cookie 失败"), 502)
	}
	patch := liveRuntimeCookies(resp)
	for k, v := range patch {
		creds[k] = v
	}
	if len(patch) > 0 && s.accounts != nil {
		_ = s.accounts.MergeRuntimeCredentials(task.AccountID, patch)
	}
	if strings.TrimSpace(sign.ValueString(creds["live_buvid"])) == "" {
		return sign.Fail("BILIBILI_LIVE_COOKIE_MISSING", "未能获取 LIVE_BUVID，请重新扫码登录", 422)
	}
	return nil
}

func liveRuntimeCookies(resp *sign.Response) map[string]any {
	patch := map[string]any{}
	if resp == nil || resp.Header == nil {
		return patch
	}
	for _, name := range []string{"LIVE_BUVID", "buvid3", "buvid4"} {
		pattern := regexp.MustCompile(`(?i)(^|,\s*)` + regexp.QuoteMeta(name) + `=([^;]+)`)
		for _, line := range resp.Header.Values("Set-Cookie") {
			if m := pattern.FindStringSubmatch(line); len(m) == 3 {
				if value, err := url.PathUnescape(m[2]); err == nil {
					key := strings.ToLower(name)
					if name == "LIVE_BUVID" {
						key = "live_buvid"
					}
					patch[key] = value
				}
			}
		}
	}
	return patch
}

func liveDevice(creds map[string]any) (string, string) {
	bytes := secure.RandomBytes(16)
	bytes[6] = (bytes[6] & 0x0f) | 0x40
	bytes[8] = (bytes[8] & 0x3f) | 0x80
	uuid := fmt.Sprintf("%x-%x-%x-%x-%x", bytes[0:4], bytes[4:6], bytes[6:8], bytes[8:10], bytes[10:16])
	return `["` + sign.ValueString(creds["live_buvid"]) + `","` + uuid + `"]`, uuid
}

type liveMedal struct {
	RoomID       int64
	RUID         int64
	MedalName    string
	MedalLevel   int
	RoomName     string
	ParentArea   int64
	AreaID       int64
	ResolveByUID bool
}

func (s *LiveService) discover(ctx context.Context, creds map[string]any) ([]liveMedal, error) {
	mid := sign.ValueString(creds["dede_user_id"])
	out := make([]liveMedal, 0, 50)
	for page := 1; page <= 20; page++ {
		resp, err := s.http.Get(ctx, "https://api.live.bilibili.com/xlive/web-ucenter/user/MedalWall", sign.RequestOptions{
			Query:   url.Values{"target_id": {mid}, "page": {strconv.Itoa(page)}, "page_size": {"50"}},
			Cookie:  s.bilibiliCookie(creds),
			Referer: "https://live.bilibili.com/",
			Headers: map[string]string{"Origin": "https://live.bilibili.com", "User-Agent": "Mozilla/5.0"},
		})
		if err != nil {
			return nil, err
		}
		if liveUpstreamUnavailable(resp) {
			return nil, sign.Fail("UPSTREAM_REQUEST_FAILED", "获取粉丝牌列表失败：上游服务暂时不可用", 502)
		}
		if resp.JSON == nil {
			return nil, sign.Fail("BILIBILI_RESPONSE_INVALID", "获取粉丝牌列表失败：响应格式错误", 502)
		}
		code := liveJSONCode(resp)
		if code == -101 {
			return nil, sign.Fail("PLUGIN_CREDENTIAL_EXPIRED", "哔哩哔哩登录状态已经失效", 422)
		}
		if code != 0 {
			return nil, sign.Fail("BILIBILI_MEDAL_FAILED", firstText(resp.JSON["message"], "获取粉丝牌列表失败"), 502)
		}
		data := sign.Map(resp.JSON["data"])
		list := sign.Slice(data["list"])
		for _, item := range list {
			m := sign.Map(item)
			if m == nil {
				continue
			}
			if v, ok := m["live_status"]; ok && sign.ValueInt(v) == 0 {
				continue
			}
			medal := sign.Map(m["medal_info"])
			if medal == nil {
				medal = sign.Map(m["medal"])
			}
			ruid := sign.ValueInt(firstNonNil(medal["target_id"], m["target_id"], m["uid"]))
			roomID := sign.ValueInt(firstNonNil(m["room_id"], m["roomid"], medal["room_id"]))
			if roomID == 0 {
				roomID = liveRoomIDFromLink(sign.ValueString(m["link"]))
			}
			resolveByUID := false
			if roomID == 0 && ruid != 0 {
				roomID = ruid
				resolveByUID = true
			}
			if roomID == 0 {
				continue
			}
			out = append(out, liveMedal{
				RoomID:       int64(roomID),
				RUID:         int64(ruid),
				MedalName:    firstText(medal["medal_name"], m["medal_name"]),
				MedalLevel:   sign.ValueInt(firstNonNil(medal["level"], m["level"])),
				RoomName:     firstText(m["target_name"], m["room_name"], medal["anchor_uname"]),
				ResolveByUID: resolveByUID,
			})
		}
		if len(list) < 50 {
			break
		}
	}
	return out, nil
}

func liveRoomIDFromLink(link string) int {
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil {
		return 0
	}
	host := strings.ToLower(u.Hostname())
	if host != "live.bilibili.com" && !strings.HasSuffix(host, ".live.bilibili.com") {
		return 0
	}
	segment := strings.Trim(strings.Split(strings.Trim(u.Path, "/"), "/")[0], " ")
	id, err := strconv.ParseInt(segment, 10, 64)
	if err != nil || id <= 0 {
		return 0
	}
	return int(id)
}

func (s *LiveService) resolveRoomByUID(ctx context.Context, creds map[string]any, uid int64) int64 {
	if uid <= 0 {
		return 0
	}
	resp, err := s.http.Get(ctx, "https://api.live.bilibili.com/room/v1/Room/getRoomInfoOld", sign.RequestOptions{
		Query:   url.Values{"mid": {strconv.FormatInt(uid, 10)}},
		Cookie:  s.bilibiliCookie(creds),
		Referer: "https://live.bilibili.com/",
		Headers: map[string]string{"Origin": "https://live.bilibili.com", "User-Agent": liveUserAgent},
	})
	if err != nil || resp.JSON == nil {
		return 0
	}
	data := sign.Map(resp.JSON["data"])
	return int64(sign.ValueInt(data["roomid"]))
}

type roomHeartbeatParams struct {
	SecretKey  string
	SecretRule []int
	Timestamp  int64
	Interval   int
}

// enterRoom 调 x25Kn/E 进入直播间并取回心跳签名参数。
func (s *LiveService) enterRoom(ctx context.Context, creds map[string]any, room liveMedal, device string, sequence int) (*roomHeartbeatParams, error) {
	mid := sign.ValueString(creds["dede_user_id"])
	form := url.Values{
		"id":         {fmt.Sprintf("[%d,%d,0,%d]", room.ParentArea, room.AreaID, room.RoomID)},
		"ruid":       {strconv.FormatInt(room.RUID, 10)},
		"ts":         {strconv.FormatInt(time.Now().UnixMilli(), 10)},
		"is_patch":   {"0"},
		"heart_beat": {"[]"},
		"ua":         {liveUserAgent},
		"csrf_token": {sign.ValueString(creds["bili_jct"])},
		"csrf":       {sign.ValueString(creds["bili_jct"])},
		"visit_id":   {""},
		"device":     {device},
		"mid":        {mid},
	}
	resp, err := s.http.PostForm(ctx, "https://live-trace.bilibili.com/xlive/data-interface/v1/x25Kn/E", sign.RequestOptions{
		Form:    form,
		Cookie:  s.bilibiliCookie(creds),
		Referer: "https://live.bilibili.com/" + strconv.FormatInt(room.RoomID, 10),
		Headers: map[string]string{"Origin": "https://live.bilibili.com", "User-Agent": liveUserAgent},
	})
	if err != nil {
		return nil, err
	}
	if liveUpstreamUnavailable(resp) {
		return nil, sign.Fail("UPSTREAM_REQUEST_FAILED", "进入直播间失败：上游服务暂时不可用", 502)
	}
	if resp.JSON == nil {
		return nil, sign.Fail("BILIBILI_RESPONSE_INVALID", "进入直播间失败：响应格式错误", 502)
	}
	code := liveJSONCode(resp)
	if code == -101 {
		return nil, sign.Fail("PLUGIN_CREDENTIAL_EXPIRED", "哔哩哔哩登录状态已经失效", 422)
	}
	if code != 0 {
		return nil, sign.Fail("BILIBILI_LIVE_ENTER_FAILED", firstText(resp.JSON["message"], "进入直播间失败"), 502)
	}
	data := sign.Map(resp.JSON["data"])
	params := &roomHeartbeatParams{Interval: 60}
	params.SecretKey = sign.ValueString(data["secret_key"])
	params.Timestamp = int64(sign.ValueInt(data["timestamp"]))
	if v := asInt(data["heartbeat_interval"]); v > 0 {
		params.Interval = clampInt(v, 45, 120)
	}
	if rules := sign.Slice(data["secret_rule"]); rules != nil {
		for _, r := range rules {
			params.SecretRule = append(params.SecretRule, sign.ValueInt(r))
		}
	}
	return params, nil
}

type liveHeartbeatPayload struct {
	Platform string `json:"platform"`
	ParentID int64  `json:"parent_id"`
	AreaID   int64  `json:"area_id"`
	SeqID    int    `json:"seq_id"`
	RoomID   int64  `json:"room_id"`
	Buvid    string `json:"buvid"`
	UUID     string `json:"uuid"`
	Ets      int64  `json:"ets"`
	Time     int    `json:"time"`
	Ts       int64  `json:"ts"`
}

func (s *LiveService) heartbeat(ctx context.Context, creds map[string]any, room liveMedal,
	params *roomHeartbeatParams, device, uuid string, sequence int) (*roomHeartbeatParams, error) {
	ts := time.Now().UnixMilli()
	payload := liveHeartbeatPayload{
		Platform: "web",
		ParentID: room.ParentArea,
		AreaID:   room.AreaID,
		SeqID:    sequence,
		RoomID:   room.RoomID,
		Buvid:    sign.ValueString(creds["live_buvid"]),
		UUID:     uuid,
		Ets:      params.Timestamp,
		Time:     60,
		Ts:       ts,
	}
	raw, _ := json.Marshal(payload)
	signature, err := s.signer.Sign(string(raw), params.SecretRule, params.SecretKey)
	if err != nil {
		return nil, sign.Fail("BILIBILI_LIVE_SIGN_FAILED", err.Error(), 502)
	}
	form := url.Values{
		"s":          {signature},
		"id":         {fmt.Sprintf("[%d,%d,%d,%d]", room.ParentArea, room.AreaID, sequence, room.RoomID)},
		"ets":        {strconv.FormatInt(params.Timestamp, 10)},
		"benchmark":  {params.SecretKey},
		"time":       {"60"},
		"ts":         {strconv.FormatInt(ts, 10)},
		"ua":         {liveUserAgent},
		"csrf_token": {sign.ValueString(creds["bili_jct"])},
		"csrf":       {sign.ValueString(creds["bili_jct"])},
		"visit_id":   {""},
		"device":     {device},
	}
	resp, err := s.http.PostForm(ctx, "https://live-trace.bilibili.com/xlive/data-interface/v1/x25Kn/X", sign.RequestOptions{
		Form:    form,
		Cookie:  s.bilibiliCookie(creds),
		Referer: "https://live.bilibili.com/" + strconv.FormatInt(room.RoomID, 10),
		Headers: map[string]string{"Origin": "https://live.bilibili.com", "User-Agent": liveUserAgent},
	})
	if err != nil {
		return nil, err
	}
	if liveUpstreamUnavailable(resp) {
		return nil, sign.Fail("UPSTREAM_REQUEST_FAILED", "心跳失败：上游服务暂时不可用", 502)
	}
	if resp.JSON == nil {
		return nil, sign.Fail("BILIBILI_RESPONSE_INVALID", "心跳失败：响应格式错误", 502)
	}
	code := liveJSONCode(resp)
	if code == -101 {
		return nil, sign.Fail("PLUGIN_CREDENTIAL_EXPIRED", "哔哩哔哩登录状态已经失效", 422)
	}
	if code != 0 {
		return nil, sign.Fail("BILIBILI_LIVE_HEARTBEAT_FAILED", firstText(resp.JSON["message"], "心跳失败"), 502)
	}
	data := sign.Map(resp.JSON["data"])
	if key := sign.ValueString(data["secret_key"]); key != "" {
		params.SecretKey = key
	}
	if rules := sign.Slice(data["secret_rule"]); rules != nil {
		params.SecretRule = params.SecretRule[:0]
		for _, r := range rules {
			params.SecretRule = append(params.SecretRule, sign.ValueInt(r))
		}
	}
	if ts := sign.ValueInt(data["timestamp"]); ts > 0 {
		params.Timestamp = int64(ts)
	}
	if interval := asInt(data["heartbeat_interval"]); interval > 0 {
		params.Interval = clampInt(interval, 45, 120)
	}
	return params, nil
}

func liveHeartbeatWait(interval int) time.Duration {
	seconds := clampInt(interval, 45, 120) + 1 + int(secure.RandomBytes(1)[0]%4)
	return time.Duration(seconds) * time.Second
}

func liveUpstreamUnavailable(resp *sign.Response) bool {
	if resp == nil {
		return true
	}
	return resp.Status == 0 || resp.Status == 429 || resp.Status >= 500
}

// liveJSONCode 把缺失 code 视为失败。PHP 版 assertApiSuccess 缺 code 时
// 默认 -1，Go 的 ValueInt(nil) 会得到 0，不能直接沿用。
func liveJSONCode(resp *sign.Response) int {
	if resp == nil || resp.JSON == nil {
		return -1
	}
	raw, ok := resp.JSON["code"]
	if !ok || raw == nil {
		return -1
	}
	return sign.ValueInt(raw)
}

type liveRoomInfo struct {
	ParentArea int64
	AreaID     int64
	Name       string
	LiveStatus int
}

func (s *LiveService) roomInfo(ctx context.Context, creds map[string]any, roomID int64) (liveRoomInfo, error) {
	resp, err := s.http.Get(ctx, "https://api.live.bilibili.com/room/v1/Room/get_info", sign.RequestOptions{
		Query:   url.Values{"room_id": {strconv.FormatInt(roomID, 10)}},
		Cookie:  s.bilibiliCookie(creds),
		Referer: "https://live.bilibili.com/" + strconv.FormatInt(roomID, 10),
	})
	if err != nil {
		return liveRoomInfo{}, err
	}
	if liveUpstreamUnavailable(resp) {
		return liveRoomInfo{}, sign.Fail("UPSTREAM_REQUEST_FAILED", "读取直播间信息失败：上游服务暂时不可用", 502)
	}
	if resp.JSON == nil {
		return liveRoomInfo{}, sign.Fail("BILIBILI_RESPONSE_INVALID", "读取直播间信息失败：响应格式错误", 502)
	}
	code := liveJSONCode(resp)
	if code == -101 {
		return liveRoomInfo{}, sign.Fail("PLUGIN_CREDENTIAL_EXPIRED", "哔哩哔哩登录状态已经失效", 422)
	}
	if code != 0 {
		return liveRoomInfo{}, sign.Fail("BILIBILI_ROOM_INFO_FAILED", firstText(resp.JSON["message"], "读取直播间信息失败"), 502)
	}
	data := sign.Map(resp.JSON["data"])
	return liveRoomInfo{
		ParentArea: int64(sign.ValueInt(data["parent_area_id"])),
		AreaID:     int64(sign.ValueInt(data["area_id"])),
		Name:       sign.ValueString(data["title"]),
		LiveStatus: sign.ValueInt(data["live_status"]),
	}, nil
}

func (s *LiveService) sendDanmaku(ctx context.Context, creds map[string]any, room liveMedal, content string) error {
	form := url.Values{
		"bubble": {"0"}, "msg": {content}, "color": {"16777215"}, "mode": {"1"}, "fontsize": {"25"},
		"rnd": {strconv.FormatInt(time.Now().Unix(), 10)}, "roomid": {strconv.FormatInt(room.RoomID, 10)},
		"csrf": {sign.ValueString(creds["bili_jct"])}, "csrf_token": {sign.ValueString(creds["bili_jct"])},
	}
	resp, err := s.http.PostForm(ctx, "https://api.live.bilibili.com/msg/send", sign.RequestOptions{
		Form:    form,
		Cookie:  s.bilibiliCookie(creds),
		Referer: "https://live.bilibili.com/" + strconv.FormatInt(room.RoomID, 10),
		Headers: map[string]string{"Origin": "https://live.bilibili.com", "User-Agent": liveUserAgent},
	})
	return liveActionResponse(resp, err, "发送弹幕失败")
}

func (s *LiveService) sendLike(ctx context.Context, creds map[string]any, room liveMedal, count int) error {
	form := url.Values{
		"click_time": {strconv.Itoa(count)}, "room_id": {strconv.FormatInt(room.RoomID, 10)},
		"uid": {sign.ValueString(creds["dede_user_id"])}, "anchor_id": {strconv.FormatInt(room.RUID, 10)},
		"csrf": {sign.ValueString(creds["bili_jct"])}, "csrf_token": {sign.ValueString(creds["bili_jct"])},
	}
	resp, err := s.http.PostForm(ctx, "https://api.live.bilibili.com/xlive/app-ucenter/v1/like_info_v3/like/likeReportV3", sign.RequestOptions{
		Form:    form,
		Cookie:  s.bilibiliCookie(creds),
		Referer: "https://live.bilibili.com/" + strconv.FormatInt(room.RoomID, 10),
		Headers: map[string]string{"Origin": "https://live.bilibili.com", "User-Agent": liveUserAgent},
	})
	return liveActionResponse(resp, err, "直播间点赞失败")
}

func liveActionResponse(resp *sign.Response, err error, action string) error {
	if err != nil {
		return err
	}
	if liveUpstreamUnavailable(resp) {
		return sign.Fail("UPSTREAM_REQUEST_FAILED", action+"：上游服务暂时不可用", 502)
	}
	if resp.JSON == nil {
		return sign.Fail("BILIBILI_RESPONSE_INVALID", action+"：响应格式错误", 502)
	}
	code := liveJSONCode(resp)
	if code == -101 {
		return sign.Fail("PLUGIN_CREDENTIAL_EXPIRED", "哔哩哔哩登录状态已经失效", 422)
	}
	if code != 0 {
		return sign.Fail("BILIBILI_LIVE_ACTION_FAILED", action+"："+firstText(resp.JSON["message"], "上游拒绝请求"), 502)
	}
	return nil
}

// RunSession 执行一次完整的挂机任务（由 live worker 调用）。
func (s *LiveService) RunSession(ctx context.Context, task *model.SignTask, workerID string) {
	var runID int64
	var sessionID int64
	defer func() {
		if rec := recover(); rec != nil {
			s.logger.Error("live worker panic",
				slog.Int64("task", task.ID), slog.Any("panic", rec))
			var sid *int64
			if sessionID > 0 {
				sid = &sessionID
			}
			s.finish(task, sid, runID, "failed", 0, 0, 0, 1, "LIVE_WORKER_PANIC", "直播任务执行异常，请稍后重试",
				map[string]any{"rooms_failed": 1, "worker_panic": true})
		}
	}()
	if s.tasks != nil {
		var done func()
		ctx, done = s.tasks.registerRunCancel(ctx, task.ID)
		defer done()
	}
	var currentStatus string
	if err := s.store.Read.Get(&currentStatus, `SELECT status FROM TF_sign_tasks WHERE id=?`, task.ID); err != nil || currentStatus != "running" {
		return
	}
	started := time.Now()
	var ownerStatus string
	if err := s.store.Read.Get(&ownerStatus, `SELECT status FROM TF_users WHERE id = ?`, task.UserID); err != nil || ownerStatus != "active" {
		s.finish(task, nil, 0, "failed", 0, 0, 0, 1, "USER_DISABLED", "任务所属用户已停用")
		return
	}
	acc, err := s.accounts.findOwned(task.UserID, task.AccountID)
	if err != nil {
		s.finish(task, nil, 0, "failed", 0, 0, 0, 1, "PLUGIN_ACCOUNT_DISABLED", err.Error())
		return
	}
	if acc.Status != "active" {
		s.finish(task, nil, 0, "failed", 0, 0, 0, 1, "PLUGIN_ACCOUNT_DISABLED", "插件账号当前不可执行")
		return
	}
	creds, err := s.accounts.DecryptedCredential(acc)
	if err != nil {
		s.finish(task, nil, 0, "failed", 0, 0, 0, 1, "PLUGIN_CREDENTIAL_MISSING", err.Error())
		return
	}
	if err := s.ensureLiveBuvid(ctx, task, creds); err != nil {
		s.finish(task, nil, 0, "failed", 0, 0, 0, 1, errorCode(err), err.Error())
		return
	}
	settings := unmarshalMap(acc.SettingsJSON)
	target := liveTargetHeartbeats(settings)
	maxRooms := liveMaxRooms(settings)
	maxFailures := liveMaxFailures(settings)

	// 同一账号同时只允许一个直播会话。PHP 在事务里锁账号行；这里在领取后、
	// 创建会话前再检查一次，并依靠创建会话时的 NOT EXISTS 原子条件兜住竞态。
	s.expireStaleSessions()
	if s.accountHasActiveSession(task.AccountID, task.ID) {
		s.requeueLiveTask(task, "LIVE_SESSION_CONFLICT", "同一账号已有直播会话在运行，稍后重试")
		return
	}

	var medals []liveMedal
	if err := s.withRetry(ctx, maxFailures, func() error {
		discoverCtx, discoverCancel := context.WithTimeout(ctx, liveMinDuration)
		defer discoverCancel()
		var discoverErr error
		medals, discoverErr = s.discover(discoverCtx, creds)
		return discoverErr
	}); err != nil {
		s.finish(task, nil, 0, "failed", 0, 0, 0, 1, errorCode(err), err.Error())
		return
	}
	skipLevel20 := true
	if v, ok := settings["live_skip_level_20_medal"]; ok {
		skipLevel20 = truthy(v)
	}
	if skipLevel20 {
		filtered := medals[:0]
		for _, medal := range medals {
			if medal.MedalLevel < 20 {
				filtered = append(filtered, medal)
			}
		}
		medals = filtered
	}
	if len(medals) == 0 {
		s.finish(task, nil, 0, "succeeded", 0, 0, 0, 0, "", "没有符合条件的粉丝牌，已跳过本次挂机")
		return
	}

	runID, err = s.startRun(task, workerID, started)
	if err != nil {
		s.logger.Error("create live run failed", slog.String("error", err.Error()))
		s.finish(task, nil, 0, "failed", 0, 0, 0, 1, "LIVE_RUN_CREATE_FAILED", "创建直播执行记录失败")
		return
	}

	active, adopted := s.activeSession(task.ID)
	var sessionExpires time.Time
	progress := map[int64]liveRoomProgress{}
	if adopted {
		sessionID = active.ID
		s.updateSession(sessionID, map[string]any{"run_id": runID, "task_id": task.ID})
		target = clampInt(active.TargetHeartbeats, 1, 180)
		maxRooms = clampInt(active.MaxRooms, 1, 5)
		maxFailures = clampInt(active.MaxFailures, 1, 20)
		sessionExpires, _ = database.Parse(active.ExpiresAt)
		progress = s.loadRoomProgress(sessionID)
	} else {
		duration := liveSessionDuration(maxRooms, target)
		sessionExpires = time.Now().Add(duration)
		now := database.Now()
		sessionNo := secure.RandomHex(16)
		res, err := s.store.Write.Exec(`INSERT INTO TF_bilibili_live_sessions
			(session_no, task_id, run_id, user_id, account_id, status, target_heartbeat_count, max_failures,
			 max_rooms, settings_json, expires_at, started_at, created_at, updated_at)
			SELECT ?,?,?,?,?, 'running', ?,?,?,?,?,?,?,?
			WHERE NOT EXISTS (
			  SELECT 1 FROM TF_bilibili_live_sessions
			  WHERE account_id=? AND status IN ('running','discovering') AND expires_at > ?
			)`,
			sessionNo, task.ID, runID, task.UserID, task.AccountID, target, maxFailures,
			maxRooms, mustJSON(settings), database.Ts(sessionExpires), now, now, now,
			task.AccountID, now)
		if err != nil {
			s.finish(task, nil, runID, "failed", 0, 0, 0, 1, "LIVE_SESSION_FAILED", "创建挂机会话失败")
			return
		}
		if affected, _ := res.RowsAffected(); affected == 0 {
			s.cancelRun(runID, "LIVE_SESSION_CONFLICT", "同一账号已有直播会话在运行")
			s.requeueLiveTask(task, "LIVE_SESSION_CONFLICT", "同一账号已有直播会话在运行，稍后重试")
			return
		}
		sessionID, _ = res.LastInsertId()
	}

	remaining := time.Until(sessionExpires)
	if remaining <= 0 {
		remaining = time.Minute
	}
	sessionCtx, cancel := context.WithTimeout(ctx, remaining)
	defer cancel()

	completedRooms, partialRooms, failedRooms, skippedRooms := 0, 0, 0, 0
	var failures []string
	liveCredentialCode := ""
	selected := 0
	for _, room := range progress {
		switch room.Status {
		case "completed":
			completedRooms++
			selected++
		case "skipped":
			skippedRooms++
		case "failed":
			// 失败房间不占本轮名额，后续仍会重新尝试。
		default:
			selected++
		}
	}
	seen := map[int64]bool{}
	processed := map[int64]bool{}
	recordRoom := func(sequence int, medal liveMedal, status, code, message string, count int) {
		if message == "" {
			message = "直播挂机完成"
		}
		s.upsertLiveRoomRecord(task, runID, sequence, medal, status, code, message, count, target)
	}

	for idx, medal := range medals {
		if sessionCtx.Err() != nil {
			remainingRooms := len(medals) - idx
			failedRooms += remainingRooms
			failures = append(failures, fmt.Sprintf("%d 个直播间未处理：会话超时", remainingRooms))
			break
		}
		if seen[medal.RoomID] {
			continue
		}
		seen[medal.RoomID] = true
		processed[medal.RoomID] = true

		existing, hasExisting := progress[medal.RoomID]
		if hasExisting {
			switch existing.Status {
			case "completed":
				recordRoom(idx+1, medal, "succeeded", "0", "直播挂机完成", existing.HeartbeatCount)
				continue
			case "skipped":
				recordRoom(idx+1, medal, "skipped", "LIVE_ROOM_SKIPPED", "直播间已跳过", existing.HeartbeatCount)
				continue
			}
		}

		if medal.ResolveByUID {
			var resolved int64
			err := s.withRetry(sessionCtx, maxFailures, func() error {
				resolved = s.resolveRoomByUID(sessionCtx, creds, medal.RUID)
				if resolved <= 0 {
					return sign.Fail("BILIBILI_LIVE_ROOM_RESOLVE_FAILED", "无法解析直播间房间号", 502)
				}
				return nil
			})
			if err != nil {
				if code := errorCode(err); liveCredentialCode == "" && isCredentialFailureCode(code) {
					liveCredentialCode = code
				}
				failedRooms++
				failures = append(failures, medal.MedalName+": "+err.Error())
				recordRoom(idx+1, medal, "failed", errorCode(err), err.Error(), 0)
				if liveCredentialCode != "" {
					break
				}
				continue
			}
			medal.RoomID = resolved
			medal.ResolveByUID = false
		}

		var info liveRoomInfo
		if err := s.withRetry(sessionCtx, maxFailures, func() error {
			var err error
			info, err = s.roomInfo(sessionCtx, creds, medal.RoomID)
			return err
		}); err != nil {
			if code := errorCode(err); liveCredentialCode == "" && isCredentialFailureCode(code) {
				liveCredentialCode = code
			}
			failedRooms++
			failures = append(failures, medal.MedalName+": "+err.Error())
			recordRoom(idx+1, medal, "failed", errorCode(err), err.Error(), existing.HeartbeatCount)
			if liveCredentialCode != "" {
				break
			}
			continue
		}
		medal.ParentArea, medal.AreaID = info.ParentArea, info.AreaID
		if info.Name != "" {
			medal.RoomName = info.Name
		}
		if info.LiveStatus == 0 {
			skippedRooms++
			if hasExisting {
				s.updateRoom(existing.ID, map[string]any{"status": "skipped", "last_error_code": "LIVE_ROOM_OFFLINE",
					"last_error_message": "主播当前未开播", "next_heartbeat_at": nil, "finished_at": database.Now()})
			}
			recordRoom(idx+1, medal, "skipped", "LIVE_ROOM_OFFLINE", "主播当前未开播", existing.HeartbeatCount)
			continue
		}
		if !hasExisting {
			if selected >= maxRooms {
				skippedRooms++
				recordRoom(idx+1, medal, "skipped", "LIVE_ROOM_LIMIT_REACHED", "已达到本账号最大挂机直播间数量", 0)
				continue
			}
			selected++
		}

		device, deviceUUID := liveDevice(creds)
		roomStarted := time.Now()
		roomRowID := existing.ID
		if !hasExisting {
			if _, err := s.store.Write.Exec(`INSERT OR IGNORE INTO TF_bilibili_live_room_sessions
				(session_id, room_id, ruid, medal_target_id, parent_area_id, area_id, room_name, medal_name, medal_level,
				 status, sequence_no, heartbeat_count, started_at, created_at, updated_at)
				VALUES(?,?,?,?,?,?,?,?,?, 'entering', ?,0,?,?,?)`,
				sessionID, medal.RoomID, medal.RUID, medal.RUID, medal.ParentArea, medal.AreaID,
				medal.RoomName, medal.MedalName, medal.MedalLevel, idx, roomStarted.Format(database.TimeLayout), database.Now(), database.Now()); err != nil {
				failedRooms++
				failures = append(failures, medal.MedalName+": 创建房间记录失败")
				recordRoom(idx+1, medal, "failed", "LIVE_ROOM_RECORD_FAILED", "创建房间记录失败", 0)
				continue
			}
			_ = s.store.Read.Get(&roomRowID, `SELECT id FROM TF_bilibili_live_room_sessions WHERE session_id=? AND room_id=?`, sessionID, medal.RoomID)
			if roomRowID == 0 {
				failedRooms++
				failures = append(failures, medal.MedalName+": 创建房间记录失败")
				recordRoom(idx+1, medal, "failed", "LIVE_ROOM_RECORD_FAILED", "创建房间记录失败", 0)
				continue
			}
		}

		if settingsBool(settings, "live_send_danmaku_enabled", false) {
			content := firstText(settings["live_danmaku_content"], "OvO")
			if err := s.withRetry(sessionCtx, maxFailures, func() error {
				return s.sendDanmaku(sessionCtx, creds, medal, content)
			}); err != nil {
				if code := errorCode(err); liveCredentialCode == "" && isCredentialFailureCode(code) {
					liveCredentialCode = code
				}
				failedRooms++
				failures = append(failures, medal.MedalName+": "+err.Error())
				s.updateRoom(roomRowID, map[string]any{"status": "failed", "last_error_code": errorCode(err),
					"last_error_message": truncate(err.Error(), 500), "next_heartbeat_at": nil, "finished_at": database.Now()})
				recordRoom(idx+1, medal, "failed", errorCode(err), err.Error(), 0)
				if liveCredentialCode != "" {
					break
				}
				continue
			}
		}
		if settingsBool(settings, "live_like_enabled", true) {
			likeCount := asInt(settings["live_like_count"])
			if likeCount <= 0 {
				likeCount = 30
			}
			likeCount = clampInt(likeCount, 1, 100)
			if err := s.withRetry(sessionCtx, maxFailures, func() error {
				return s.sendLike(sessionCtx, creds, medal, likeCount)
			}); err != nil {
				if code := errorCode(err); liveCredentialCode == "" && isCredentialFailureCode(code) {
					liveCredentialCode = code
				}
				failedRooms++
				failures = append(failures, medal.MedalName+": "+err.Error())
				s.updateRoom(roomRowID, map[string]any{"status": "failed", "last_error_code": errorCode(err),
					"last_error_message": truncate(err.Error(), 500), "next_heartbeat_at": nil, "finished_at": database.Now()})
				recordRoom(idx+1, medal, "failed", errorCode(err), err.Error(), 0)
				if liveCredentialCode != "" {
					break
				}
				continue
			}
		}

		count := existing.HeartbeatCount
		if count <= 0 {
			count = 1
		}
		sequence := count
		var params *roomHeartbeatParams
		if err := s.withRetry(sessionCtx, maxFailures, func() error {
			var err error
			params, err = s.enterRoom(sessionCtx, creds, medal, device, sequence)
			return err
		}); err != nil {
			if code := errorCode(err); liveCredentialCode == "" && isCredentialFailureCode(code) {
				liveCredentialCode = code
			}
			failedRooms++
			failures = append(failures, medal.MedalName+": "+err.Error())
			s.updateRoom(roomRowID, map[string]any{"status": "failed", "last_error_code": errorCode(err),
				"last_error_message": truncate(err.Error(), 500), "next_heartbeat_at": nil, "finished_at": database.Now()})
			recordRoom(idx+1, medal, "failed", errorCode(err), err.Error(), count)
			if liveCredentialCode != "" {
				break
			}
			continue
		}

		var heartbeatErr error
		s.writeProgress(sessionID, roomRowID, count)
		recordRoom(idx+1, medal, "running", "", "直播挂机进行中", count)
		for count < target {
			select {
			case <-sessionCtx.Done():
				heartbeatErr = sessionCtx.Err()
			case <-time.After(liveHeartbeatWait(params.Interval)):
			}
			if heartbeatErr != nil {
				break
			}
			var next *roomHeartbeatParams
			err := s.withRetry(sessionCtx, maxFailures, func() error {
				var beatErr error
				next, beatErr = s.heartbeat(sessionCtx, creds, medal, params, device, deviceUUID, sequence)
				return beatErr
			})
			if err != nil {
				heartbeatErr = err
				if code := errorCode(err); liveCredentialCode == "" && isCredentialFailureCode(code) {
					liveCredentialCode = code
				}
				break
			}
			params = next
			sequence++
			count++
			s.writeProgress(sessionID, roomRowID, count)
			recordRoom(idx+1, medal, "running", "", "直播挂机进行中", count)
		}

		status := "completed"
		recordStatus, recordCode := "succeeded", "0"
		recordMessage := "直播挂机完成"
		if count < target {
			status = "partial"
			recordStatus = "failed"
			recordCode = "BILIBILI_LIVE_PARTIAL"
			recordMessage = fmt.Sprintf("直播挂机未完成：%d/%d 次心跳", count, target)
			if count == 0 {
				status = "failed"
			}
			if heartbeatErr != nil {
				failures = append(failures, medal.MedalName+": "+heartbeatErr.Error())
			}
		}
		s.updateRoom(roomRowID, map[string]any{"status": status, "heartbeat_count": count,
			"sequence_no": sequence, "next_heartbeat_at": nil, "finished_at": database.Now()})
		recordRoom(idx+1, medal, recordStatus, recordCode, recordMessage, count)
		switch {
		case count >= target:
			completedRooms++
		case count > 0:
			partialRooms++
		default:
			failedRooms++
		}
		if liveCredentialCode != "" {
			if remainingRooms := len(medals) - idx - 1; remainingRooms > 0 {
				failedRooms += remainingRooms
				failures = append(failures, fmt.Sprintf("凭据失效，剩余 %d 个直播间未处理", remainingRooms))
			}
			break
		}
	}

	// 续跑时数据库里存在、但本轮勋章列表已不包含的房间，不能静默丢失。
	for roomID, room := range progress {
		if processed[roomID] {
			continue
		}
		switch room.Status {
		case "completed", "skipped":
			continue
		}
		failedRooms++
		s.updateRoom(room.ID, map[string]any{"status": "failed", "last_error_code": "LIVE_ROOM_MISSING",
			"last_error_message": "本轮粉丝牌列表已不包含该直播间", "next_heartbeat_at": nil, "finished_at": database.Now()})
	}

	status, successCount, failedCount := liveOutcome(completedRooms, partialRooms, failedRooms, skippedRooms)
	roomsTotal := completedRooms + partialRooms + failedRooms + skippedRooms
	summary := fmt.Sprintf("%d 个直播间完成，%d 个部分完成，%d 个跳过，%d 个失败", completedRooms, partialRooms, skippedRooms, failedRooms)
	message := "粉丝牌挂机完成：" + summary
	code := ""
	if status == "failed" {
		code = "BILIBILI_LIVE_FAILED"
		message = "粉丝牌挂机失败：" + summary
		if len(failures) > 0 {
			message = failures[0]
		}
	} else if status == "partial" {
		code = "BILIBILI_LIVE_PARTIAL"
		message = "粉丝牌挂机部分完成：" + summary
	}
	if liveCredentialCode != "" && status != "succeeded" {
		code = liveCredentialCode
		if len(failures) > 0 {
			message = failures[0]
		}
	}
	finalSummary := map[string]any{
		"rooms_total": roomsTotal, "rooms_succeeded": completedRooms, "rooms_partial": partialRooms,
		"rooms_skipped": skippedRooms, "rooms_failed": failedRooms,
		"target_heartbeats": target, "max_failures": maxFailures,
		"duration_ms": time.Since(started).Milliseconds(),
	}
	sessionStatus := "completed"
	if status == "failed" {
		sessionStatus = "failed"
	}
	s.updateSession(sessionID, map[string]any{
		"status": sessionStatus, "summary_json": mustJSON(finalSummary), "finished_at": database.Now(),
	})
	s.finish(task, &sessionID, runID, status, successCount, 0, skippedRooms, failedCount, code, message, finalSummary)
}

// ---------- 直播辅助 ----------

type liveSessionProgress struct {
	ID               int64  `db:"id"`
	TargetHeartbeats int    `db:"target_heartbeat_count"`
	MaxFailures      int    `db:"max_failures"`
	MaxRooms         int    `db:"max_rooms"`
	ExpiresAt        string `db:"expires_at"`
}

type liveRoomProgress struct {
	ID             int64  `db:"id"`
	RoomID         int64  `db:"room_id"`
	Status         string `db:"status"`
	HeartbeatCount int    `db:"heartbeat_count"`
}

// expireStaleSessions 清掉过期或任务已不在运行的悬挂会话，避免同账号
// 后续任务被一个已经死亡的会话长期挡住。
func (s *LiveService) expireStaleSessions() {
	now := database.Now()
	cutoff := database.Ts(time.Now().Add(-liveRecoverFallback))
	_, _ = s.store.Write.Exec(`UPDATE TF_bilibili_live_sessions SET status='expired', finished_at=?, updated_at=?
		WHERE status IN ('running','discovering') AND (
		  expires_at <= ? OR (
		    updated_at < ? AND NOT EXISTS (
		      SELECT 1 FROM TF_sign_tasks t
		      WHERE t.id=TF_bilibili_live_sessions.task_id AND t.status IN ('running','retrying','pending')
		    )
		  )
		)`, now, now, now, cutoff)
}

func (s *LiveService) upsertLiveRoomRecord(task *model.SignTask, runID int64, sequence int, medal liveMedal,
	status, code, message string, count, target int) {
	if task == nil || runID <= 0 {
		return
	}
	now := database.Now()
	var finished any
	switch status {
	case "succeeded", "failed", "skipped":
		finished = now
	}
	_, err := s.store.Write.Exec(`INSERT INTO TF_sign_records
		(task_id, run_id, user_id, account_id, plugin_code, record_key, sequence_no, schema_version, action,
		 target_type, target_id, target_name, status, result_code, message, reward_json, metrics_json,
		 safe_result_json, started_at, finished_at, created_at)
		VALUES(?,?,?,?, 'bilibili', ?,?,1, 'live_fans_medal', 'live', ?, ?, ?, ?, ?, '[]', ?, '{}', ?, ?, ?)
		ON CONFLICT(run_id, record_key) DO UPDATE SET
		  target_id=excluded.target_id, target_name=excluded.target_name, status=excluded.status,
		  result_code=excluded.result_code, message=excluded.message, metrics_json=excluded.metrics_json,
		  finished_at=excluded.finished_at`,
		task.ID, runID, task.UserID, task.AccountID, fmt.Sprintf("live:room:%d", medal.RoomID), sequence,
		fmt.Sprintf("%d", medal.RoomID), firstText(medal.RoomName, medal.MedalName, fmt.Sprintf("直播间 %d", medal.RoomID)),
		status, nullableString(code), nullableString(truncate(message, 500)),
		mustJSON(map[string]any{"heartbeat_count": count, "target": target, "medal_name": medal.MedalName, "medal_level": medal.MedalLevel}),
		now, finished, now)
	if err != nil {
		s.logger.Warn("save live room record failed", slog.String("error", err.Error()), slog.Int64("room", medal.RoomID))
	}
}

func (s *LiveService) accountHasActiveSession(accountID, exceptTaskID int64) bool {
	var count int
	err := s.store.Read.Get(&count, `SELECT COUNT(*) FROM TF_bilibili_live_sessions
		WHERE account_id=? AND task_id<>? AND status IN ('running','discovering') AND expires_at > ?`,
		accountID, exceptTaskID, database.Now())
	return err == nil && count > 0
}

func (s *LiveService) activeSession(taskID int64) (liveSessionProgress, bool) {
	var row liveSessionProgress
	err := s.store.Read.Get(&row, `SELECT id, target_heartbeat_count, max_failures, max_rooms, expires_at
		FROM TF_bilibili_live_sessions WHERE task_id=? AND status IN ('running','discovering')
		ORDER BY id DESC LIMIT 1`, taskID)
	if err != nil {
		return row, false
	}
	expires, ok := database.Parse(row.ExpiresAt)
	if !ok || !expires.After(time.Now()) {
		s.updateSession(row.ID, map[string]any{"status": "expired", "finished_at": database.Now()})
		return row, false
	}
	return row, true
}

func (s *LiveService) loadRoomProgress(sessionID int64) map[int64]liveRoomProgress {
	out := map[int64]liveRoomProgress{}
	rows := []liveRoomProgress{}
	if err := s.store.Read.Select(&rows, `SELECT id, room_id, status, heartbeat_count
		FROM TF_bilibili_live_room_sessions WHERE session_id=?`, sessionID); err != nil {
		return out
	}
	for _, row := range rows {
		out[row.RoomID] = row
	}
	return out
}

func (s *LiveService) requeueLiveTask(task *model.SignTask, code, message string) {
	now := database.Now()
	_, _ = s.store.Write.Exec(`UPDATE TF_sign_tasks SET status='retrying',
		attempts=CASE WHEN attempts>0 THEN attempts-1 ELSE 0 END, available_at=?, locked_at=NULL, locked_by=NULL,
		last_error_code=?, last_error_message=?, updated_at=?
		WHERE id=? AND status='running' AND locked_by=?`,
		now, code, truncate(message, 500), now, task.ID, deref(task.LockedBy))
}

func (s *LiveService) cancelRun(runID int64, code, message string) {
	if runID <= 0 {
		return
	}
	_, _ = s.store.Write.Exec(`UPDATE TF_sign_runs SET status='cancelled', failed_count=MAX(failed_count,1),
		error_code=?, error_message=?, finished_at=? WHERE id=? AND status='running'`,
		code, truncate(message, 500), database.Now(), runID)
}

func (s *LiveService) withRetry(ctx context.Context, maxFailures int, fn func() error) error {
	if maxFailures < 1 {
		maxFailures = 1
	}
	var lastErr error
	for attempt := 0; attempt < maxFailures; attempt++ {
		if attempt > 0 {
			delay := time.Duration(1<<uint(clampInt(attempt-1, 0, 8))) * time.Second
			if delay > 5*time.Minute {
				delay = 5 * time.Minute
			}
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
		err := fn()
		if err == nil {
			return nil
		}
		lastErr = err
		if isCredentialFailureCode(errorCode(err)) {
			return err
		}
	}
	return lastErr
}

func settingsBool(settings map[string]any, key string, fallback bool) bool {
	if settings == nil {
		return fallback
	}
	if value, ok := settings[key]; ok {
		return truthy(value)
	}
	return fallback
}

func liveOutcome(completed, partial, failed, skipped int) (status string, success, failedCount int) {
	failedCount = partial + failed
	switch {
	case failedCount > 0 && completed+skipped > 0:
		return "partial", completed, failedCount
	case failedCount > 0:
		return "failed", 0, failedCount
	case completed > 0:
		return "succeeded", completed, 0
	default:
		return "succeeded", 0, 0
	}
}

func (s *LiveService) startRun(task *model.SignTask, workerID string, started time.Time) (int64, error) {
	ts := database.Ts(started)
	res, err := s.store.Write.Exec(`INSERT INTO TF_sign_runs
		(run_no, task_id, attempt_no, plugin_code, worker_id, status, started_at, created_at)
		VALUES(?,?,?,?,?, 'running', ?,?)`,
		secure.RandomHex(16), task.ID, task.Attempts, task.PluginCode, workerID, ts, ts)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *LiveService) writeProgress(sessionID, roomRowID int64, count int) {
	if roomRowID == 0 {
		return
	}
	tx, err := s.store.Write.Beginx()
	if err != nil {
		return
	}
	defer func() { _ = tx.Rollback() }()
	_, _ = tx.Exec(`UPDATE TF_bilibili_live_room_sessions SET heartbeat_count=?, sequence_no=?, status='running',
		next_heartbeat_at=?, updated_at=? WHERE id=?`,
		count, count, database.Ts(time.Now().Add(liveHeartbeatInterval)), database.Now(), roomRowID)
	_, _ = tx.Exec(`UPDATE TF_bilibili_live_sessions SET updated_at=? WHERE id=?`, database.Now(), sessionID)
	_ = tx.Commit()
}

func (s *LiveService) updateRoom(id int64, fields map[string]any) {
	if id == 0 {
		return
	}
	sets := []string{"updated_at = ?"}
	args := []any{database.Now()}
	for k, v := range fields {
		sets = append(sets, k+" = ?")
		args = append(args, v)
	}
	args = append(args, id)
	_, _ = s.store.Write.Exec(`UPDATE TF_bilibili_live_room_sessions SET `+strings.Join(sets, ", ")+` WHERE id = ?`, args...)
}

func (s *LiveService) updateSession(id int64, fields map[string]any) {
	sets := []string{"updated_at = ?"}
	args := []any{database.Now()}
	for k, v := range fields {
		sets = append(sets, k+" = ?")
		args = append(args, v)
	}
	args = append(args, id)
	_, _ = s.store.Write.Exec(`UPDATE TF_bilibili_live_sessions SET `+strings.Join(sets, ", ")+` WHERE id = ?`, args...)
}

func (s *LiveService) finish(task *model.SignTask, sessionID *int64, runID int64, status string, success, already, skipped, failed int,
	code, message string, summaries ...map[string]any) {
	finished := database.Now()
	runStatus := "succeeded"
	if status == "failed" {
		runStatus = "failed"
	} else if status == "partial" {
		runStatus = "partial"
	}
	tx, err := s.store.Write.Beginx()
	if err != nil {
		return
	}
	defer func() { _ = tx.Rollback() }()

	recordStatus := "succeeded"
	if status != "succeeded" {
		recordStatus = "failed"
	}
	total := success + already + skipped + failed
	var errCode, errMsg any
	if status != "succeeded" {
		errCode = firstNonEmpty(code, "BILIBILI_LIVE_FAILED")
		errMsg = truncate(message, 500)
	}
	var summaryJSON any
	if len(summaries) > 0 && summaries[0] != nil {
		summaryJSON = mustJSON(summaries[0])
	}
	res, err := tx.Exec(`UPDATE TF_sign_tasks SET status=?, total_count=?, success_count=?, already_count=?,
		skipped_count=?, failed_count=?, last_error_code=?, last_error_message=?, summary_json=COALESCE(?, summary_json),
		locked_at=NULL, locked_by=NULL, finished_at=?, updated_at=?
		WHERE id=? AND status='running' AND locked_by=?`,
		runStatus, total, success, already, skipped, failed, errCode, errMsg, summaryJSON, finished, finished, task.ID, deref(task.LockedBy))
	if err != nil {
		return
	}
	if affected, _ := res.RowsAffected(); affected != 1 {
		if sessionID != nil && *sessionID > 0 {
			var taskStatus string
			_ = tx.Get(&taskStatus, `SELECT status FROM TF_sign_tasks WHERE id=?`, task.ID)
			sessionStatus := "failed"
			if taskStatus == "cancelled" {
				sessionStatus = "cancelled"
			}
			_, _ = tx.Exec(`UPDATE TF_bilibili_live_sessions
				SET status=?, finished_at=?, updated_at=?
				WHERE id=? AND status IN ('running','discovering')`,
				sessionStatus, finished, finished, *sessionID)
		}
		if s.tasks != nil {
			s.tasks.markRunLockLost(tx, runID)
		} else {
			_ = tx.Commit()
		}
		return
	}
	if sessionID != nil && *sessionID > 0 {
		sessionStatus := "completed"
		if status == "failed" {
			sessionStatus = "failed"
		}
		_, _ = tx.Exec(`UPDATE TF_bilibili_live_sessions
			SET status=?, finished_at=?, updated_at=?
			WHERE id=? AND status IN ('running','discovering')`,
			sessionStatus, finished, finished, *sessionID)
	}
	_, _ = tx.Exec(`UPDATE TF_plugin_accounts SET last_run_at=?, last_error_code=?, last_error_message=?,
		status=CASE WHEN ? THEN 'credential_expired' ELSE status END, updated_at=? WHERE id=?`,
		finished, errCode, errMsg, status != "succeeded" && isCredentialFailureCode(code), finished, task.AccountID)
	if runID > 0 {
		_, _ = tx.Exec(`UPDATE TF_sign_runs SET status=?, total_count=?, success_count=?, already_count=?,
			skipped_count=?, failed_count=?, error_code=?, error_message=?, summary_json=?, finished_at=? WHERE id=?`,
			runStatus, total, success, already, skipped, failed, errCode, errMsg,
			mustJSON(map[string]any{"succeeded": success, "skipped": skipped, "failed": failed, "total": total}), finished, runID)
		recordKey := "live_fans_medal:summary"
		_, _ = tx.Exec(`INSERT INTO TF_sign_records
			(task_id, run_id, user_id, account_id, plugin_code, record_key, sequence_no, schema_version, action,
			 target_type, target_name, status, result_code, message, metrics_json, finished_at, created_at)
			VALUES(?,?,?,?, 'bilibili', ?,0,1, 'live_fans_medal', 'live', '粉丝牌挂机', ?,?,?,?,?,?)`,
			task.ID, runID, task.UserID, task.AccountID, recordKey, recordStatus,
			nullableString(code), truncate(message, 500),
			mustJSON(map[string]any{"succeeded": success, "skipped": skipped, "failed": failed, "total": total}), finished, finished)
	}
	_ = tx.Commit()

	if s.tasks != nil {
		s.tasks.logger.Info("bilibili live session finished",
			slog.String("task", task.TaskNo), slog.String("status", status),
			slog.Int("success", success), slog.Int("failed", failed))
	}
	_ = base64.StdEncoding
}

func errorCode(err error) string {
	if e, ok := err.(*sign.Error); ok {
		return e.Code
	}
	return "PLUGIN_EXECUTION_FAILED"
}
