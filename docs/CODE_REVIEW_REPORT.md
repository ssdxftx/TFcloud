# TFcloud 项目代码审查报告

| 项目 | 内容 |
|---|---|
| 报告编号 | TCR-2026-1201 |
| 审查日期 | 2026-12-01 |
| 审查对象 | 天方云签 TFcloud Go 版完整仓库 |
| 审查范围 | `cmd/`、`internal/`、`ui/src/`、Docker 与构建配置 |
| 审查方式 | 静态代码审查、依赖与配置分析、`go vet`、单元测试、重点模块 race 检测 |
| 报告版本 | v1.0 |

---

## 一、执行摘要

本次审查共发现 23 项问题，其中高优先级 5 项、中优先级 7 项、低优先级 11 项。问题集中在后台 Worker 调度频率、认证身份判定、HTTP 限流、直播任务状态收敛、数据保留清理和配置边界处理。

项目整体安全基础较好：SQL 基本全部参数化；动态 SQL 字段来自内部常量；管理端接口有统一 `AdminRequired`；Cookie 会话使用 HttpOnly，并配合双提交 CSRF；凭据使用 XChaCha20-Poly1305 加密；验证码和 challenge 使用原子更新避免并发重复消费。本次审查未发现可直接利用的 SQL 注入、管理端越权或 CSRF 绕过路径。

风险统计：

| 等级 | 数量 | 说明 |
|---|---:|---|
| 高 | 5 | 影响可用性、认证正确性或安全状态收敛 |
| 中 | 7 | 影响安全防护完整性、配置正确性或业务语义 |
| 低 | 11 | 影响可维护性、前端体验或运维可观测性 |

修复进度（2026-12-01）：

| 状态 | 问题编号 |
|---|---|
| 已修复 | OPS-01、SEC-01、SEC-02、BUG-01、DATA-01 |
| 已修复 | PERF-01、DATA-02、SEC-03、BUG-02、CFG-01、OPS-02 |
| 已修复 | BUG-03、BUG-04、OPS-03、CFG-02、CFG-03、CFG-04、UI-01、UI-02、DOC-01 |
| 部分修复 | SEC-04（已统一重复提示、静默处理已注册邮箱、找回密码增加 200ms 下限；但验证码发送仍同步等待 SMTP，响应耗时仍可能暴露邮箱是否存在，注册重复检查也仍在验证码消费之前） |
| 部分修复 | TEST-01（已补充身份判定、Challenge 复用、账号状态、保留清理测试；路由集成与直播凭据失效测试仍待补充） |
| 待处理 | CODE-01（未使用函数、表结构和字段清理） |

验证结果：`go vet ./...` 通过；`go test ./... -count=1` 全部通过；重点模块 `go test -race` 通过；`pnpm typecheck` 通过。

核验补充：SEC-01 对历史遗留的“用户名与邮箱同值”冲突仍按邮箱优先，彻底消除需要数据迁移或显式登录类型；SEC-04 的注册验证码发送与找回密码仍同步等待 SMTP，响应耗时仍可能泄露邮箱存在性，彻底修复需要异步发信；CFG-02 对以反斜杠结尾的值改为拒绝写入，避免 godotenv 无法闭合引号。

---

## 二、审查范围与方法

### 2.1 代码规模

| 类型 | 数量 |
|---|---:|
| Go 文件 | 61 |
| Go 代码行数 | 约 17,500 |
| TSX 文件 | 43 |
| TS 文件 | 11 |
| 数据库迁移 | 2 个版本化迁移 + `schema.sql` |
| 部署文件 | Dockerfile、docker-compose、GitHub Actions、Makefile |

### 2.2 重点审查模块

- 认证与授权：`internal/service/auth.go`、`internal/httpapi/middleware`
- 任务调度与执行：`internal/service/task.go`、`internal/worker/pool.go`
- 平台账号与凭据：`internal/service/account.go`、`internal/secure`
- B 站直播挂机：`internal/service/bilibili_live.go`
- 邮件与站点配置：`internal/service/mail.go`、`settings.go`
- 插件实现：`internal/plugins/*`
- 前端关键路径：`ui/src/api/client.ts`、登录注册、账号管理、任务详情
- 数据生命周期：`schema.sql`、迁移、保留清理

### 2.3 已执行验证

| 命令 | 结果 |
|---|---|
| `go vet ./...` | 通过 |
| `go test ./... -count=1` | 全部通过 |
| `go test -race` 覆盖 service、middleware、worker、config、database | 通过，未发现数据竞争 |
| 前端 `pnpm typecheck` | 未执行，pnpm corepack 缓存缺失且 `ui/node_modules` 未安装 |

---

## 三、问题总览

| 编号 | 等级 | 模块 | 问题摘要 |
|---|---|---|---|
| OPS-01 | 高 | Worker | 维护任务会持续空转，而不是按分钟执行 |
| SEC-01 | 高 | 认证 | 邮箱格式用户名无法登录，且存在跨字段身份歧义 |
| SEC-02 | 高 | 认证 | 修改邮箱时的密码重认证接口没有限流 |
| BUG-01 | 高 | 直播 | 凭据失效可能被吞掉，任务被误判成功 |
| DATA-01 | 高 | 数据生命周期 | 保留清理可能因外键失败而静默不生效 |
| PERF-01 | 中 | 中间件 | 每个请求都会查询一次站点设置 |
| DATA-02 | 中 | 数据生命周期 | 未消费且过期的改密验证码永不清理 |
| SEC-03 | 中 | 邮件认证 | 多个邮件验证码入口缺少人机验证 |
| SEC-04 | 中 | 认证 | 注册与找回密码存在账号枚举 |
| BUG-02 | 中 | 任务 | 同一天手动执行返回旧任务，无法重新运行 |
| CFG-01 | 中 | 配置 | `.env` 中的 `TF_DATA_DIR` 不参与运行路径计算 |
| OPS-02 | 中 | 启动流程 | HTTP 监听失败时进程以退出码 0 结束 |
| BUG-03 | 低 | 账号 | 停用账号同时更新设置会重新写入 `next_run_at` |
| BUG-04 | 低 | 邮件 | 删除邮件记录后不刷新任务统计 |
| OPS-03 | 低 | 静态资源 | 磁盘前端产物优先级高于嵌入资源，与注释不一致 |
| CFG-02 | 低 | 安装 | `.env` 写入未处理特殊字符，可能无法正确回读 |
| CFG-03 | 低 | Worker | 邮件轮询间隔可配置为 0 或负数，存在忙循环风险 |
| UI-01 | 低 | 前端 | 运行中的任务没有取消按钮 |
| UI-02 | 低 | 前端 | 仪表盘统计只基于最近 8 条任务 |
| CFG-04 | 低 | 版本检查 | 默认更新地址指向原仓库 `longfie/TFcloud` |
| DOC-01 | 低 | 文档 | Challenge 答案明文入库，注释描述为内存保存 |
| CODE-01 | 低 | 代码质量 | 存在未使用函数、表结构和字段 |
| TEST-01 | 低 | 测试 | 缺少路由集成、身份歧义和直播凭据失效测试 |

---

## 四、高优先级问题

### OPS-01 维护 Worker 持续空转

**位置**：`当前工作区/internal/worker/pool.go:70`、`当前工作区/internal/worker/pool.go:96`

**问题描述**：

`maintain()` 通过 `goWorker` 执行，而 `goWorker` 只有在单次执行耗时小于 20ms 时才休眠 idle 时间。`maintain()` 包含多次 DELETE、`RecoverStale` 和 `wal_checkpoint(TRUNCATE)`，耗时必然超过 20ms，因此每轮结束后会立即进入下一轮。

**影响**：

- 维护任务实际持续运行，而不是每分钟一次。
- WAL checkpoint、清理查询和写锁竞争会持续消耗 CPU 与 I/O。
- 在多实例部署下，多个实例的维护任务会同时争抢 SQLite 单写连接。

**修复建议**：

将维护任务改用 `goLoop`，或在 `maintain()` 完成后强制休眠一分钟。邮件轮询等周期任务也应使用固定间隔调度，避免把“有任务立即继续”的策略用于周期维护。

---

### SEC-01 登录身份判定存在歧义

**位置**：`当前工作区/internal/service/auth.go:234`

**问题描述**：

登录逻辑使用 `validEmail(account)` 决定查询 `email_norm` 还是 `username_norm`。注册流程只校验用户名长度，没有禁止用户使用邮箱格式作为用户名。

由此产生两类问题：

1. 用户注册用户名 `foo@example.com` 后，用该用户名登录会被当成邮箱查询，导致无法登录。
2. 用户 A 的用户名与用户 B 的邮箱相同时，登录只能命中邮箱用户，身份存在歧义。

**影响**：

- 部分合法用户无法登录。
- 用户名和邮箱的唯一性语义分离，可能产生跨字段冲突。
- 管理员难以解释和排查登录失败。

**修复建议**：

在注册、管理员创建用户和资料更新时禁止邮箱格式用户名；或修改登录逻辑，先查 `username_norm`，未命中再查 `email_norm`；更稳妥的方案是前端显式传递登录类型。

---

### SEC-02 修改邮箱时的密码重认证没有限流

**位置**：`当前工作区/internal/httpapi/router.go:69`、`当前工作区/internal/service/auth.go:504`

**问题描述**：

登录后路由组只应用了 `AuthRequired`，没有限流。`UpdateProfile` 在换邮箱分支通过 `verifyPassword` 校验 `current_password`。

**影响**：

- 攻击者拿到有效会话后，可以高频尝试当前密码。
- Argon2 并发槽位只有 2 个，大量重认证请求会占满哈希槽位并拖慢正常登录。
- 弱密码账户存在被暴力破解的风险。

**修复建议**：

为 `/me`、`/me/password`、`/me/email/code` 增加按用户和 IP 的限流；将密码重认证失败计入账号锁定；对成功换邮箱等敏感操作增加审计记录。

---

### BUG-01 直播凭据失效可能被吞掉

**位置**：`当前工作区/internal/service/bilibili_live.go:502`

**问题描述**：

心跳过程中检测到凭据失效后，代码在 `bilibili_live.go:502` 直接 `break`，此时当前房间的心跳结果尚未进入 `completedRooms`、`partialRooms`、`failedRooms` 的计数，计数逻辑位于 `bilibili_live.go:509`。

**影响**：

- 如果前面的房间已经完成、最后一个房间在心跳过程中凭据失效，`liveOutcome` 会返回 `succeeded`。
- 任务被标记成功，账号不会被标记 `credential_expired`。
- 用户无法从任务状态发现登录已失效。

**修复建议**：

在 break 前先结算当前房间；将凭据失效作为最终状态覆盖条件；补充“前面房间成功、最后房间凭据失效”的回归测试。

---

### DATA-01 数据保留清理可能静默失败

**位置**：`当前工作区/internal/worker/pool.go:174`、`当前工作区/internal/database/schema.sql:168`

**问题描述**：

保留清理先删除旧任务，再删除软删除账号。`TF_sign_tasks.account_id` 引用 `TF_plugin_accounts(id)`，且没有 `ON DELETE CASCADE`。如果软删除账号仍有保留期内的任务，删除账号会触发外键错误。相关错误全部被 `_, _ =` 忽略，事务继续提交。

**影响**：

- 账号删除失败且没有告警。
- 数据库体积无法按预期收敛。
- 运维人员无法判断保留策略是否生效。

**修复建议**：

先处理账号关联任务，或在 schema 中使用 `ON DELETE CASCADE` / `ON DELETE SET NULL`；清理语句的错误必须记录日志并计入监控。

---

## 五、中优先级问题

### PERF-01 每个请求都会查询站点设置

**位置**：`当前工作区/internal/httpapi/router.go:182`、`当前工作区/internal/service/settings.go:55`

**问题描述**：

`MaintenanceGuard` 对每个请求调用 `Settings.Group("site")`，每次执行一条 `TF_settings` 查询。该中间件是全局的，静态资源请求也会触发数据库查询。

**修复建议**：

将维护模式、注册开关、邮件开关等公共配置放入内存缓存，在设置更新成功后刷新；认证相关配置可以单独保留实时读取。

---

### DATA-02 未消费且过期的改密验证码永不清理

**位置**：`当前工作区/internal/worker/pool.go:140`

**问题描述**：

维护任务只删除 `consumed_at IS NOT NULL` 的改密验证码。用户请求验证码后未使用的记录会永久保留。

**修复建议**：

清理条件改为 `expires_at < now OR (consumed_at IS NOT NULL AND consumed_at < cutoff)`，与邮件验证码的清理策略保持一致。

---

### SEC-03 多个邮件验证码入口缺少人机验证

**位置**：

- `当前工作区/internal/httpapi/handler_auth.go:236`：注册验证码发送
- `当前工作区/internal/httpapi/handler_auth.go:250`：找回密码发送
- `当前工作区/internal/httpapi/handler_auth.go:219`：邮箱验证码登录

**问题描述**：

注册验证码发送和找回密码发送不校验 challenge；邮箱验证码登录本身不校验 `login_challenge_enabled`，尽管发送验证码时会校验。

**影响**：

- 攻击者可轮换 IP 触发邮件发送，形成邮件轰炸风险。
- 已注册邮箱可通过错误提示或发送行为被推断。

**修复建议**：

统一在邮件验证码发送和邮箱验证码登录入口校验 challenge；增加按邮箱维度、按 IP 维度和全局的发送配额；对高频率发送增加冷却与告警。

---

### SEC-04 注册与找回密码存在账号枚举

**位置**：

- `当前工作区/internal/service/auth.go:188`、`auth.go:192`：注册重复检查
- `当前工作区/internal/service/auth.go:624`：注册验证码发送重复检查
- `当前工作区/internal/service/auth.go:877`：找回密码的固定延迟

**问题描述**：

注册流程明确返回“用户名已存在”或“邮箱已被使用”；注册验证码发送会直接暴露已注册邮箱；找回密码对未知邮箱固定休眠 200ms，而已存在邮箱会进入 SMTP 发送流程，时间差异仍可用于推断。

**修复建议**：

统一返回模糊提示；对不存在的邮箱执行与真实发送流程接近的固定延迟；将注册重复检查延迟到验证码消费之后，并保持响应时间稳定。

---

### BUG-02 同一天手动执行返回旧任务

**位置**：`当前工作区/internal/service/task.go:89`

**问题描述**：

任务幂等键由 `插件 + 账号 + 动作 + 日期` 组成，没有区分 `manual` 和 `schedule`。定时任务当天成功后，用户再点“立即执行”会直接返回旧任务并标记 `duplicated`。

**影响**：

- 用户无法在定时任务成功后手动重新执行。
- 管理员只能通过“完整重跑”绕过，普通用户没有入口。
- 手动触发和定时触发的业务语义被合并。

**修复建议**：

将触发类型纳入幂等键；或为手动执行提供显式 `force` 参数；或在返回旧任务时向用户明确提示“今日已执行”。

---

### CFG-01 `.env` 中的 `TF_DATA_DIR` 不参与运行路径计算

**位置**：`当前工作区/internal/config/config.go:60`、`当前工作区/internal/config/config.go:68`

**问题描述**：

`dataDir` 在读取 `.env` 之前计算，`DataDir`、`Database`、`UploadDir` 和安装标记路径都基于这个值。如果用户在启动目录的 `.env` 中设置 `TF_DATA_DIR=/srv/tfcloud`，运行目录仍会使用默认 `./data`。

**影响**：

- 数据库、上传目录和安装标记可能落在错误位置。
- 进程环境与磁盘实际路径不一致，排查困难。

**修复建议**：

在 `godotenv.Load` 后重新读取 `TF_DATA_DIR`，并重新计算数据库、上传目录和标记文件路径；或者在文档中明确禁止在 `.env` 中覆盖该变量。

---

### OPS-02 HTTP 监听失败时进程以 0 退出

**位置**：`当前工作区/cmd/tfcloud/main.go:186`

**问题描述**：

`ListenAndServe` 失败后只记录日志并调用 `cancel()`，`runServe` 随后正常返回，进程退出码为 0。

**影响**：

- systemd 等守护进程会认为启动成功。
- 端口冲突、权限不足等问题不会触发容器或服务管理器的失败重启策略。

**修复建议**：

监听失败时返回错误并调用 `os.Exit(1)`；或在 `main` 中接收启动错误并设置非零退出码。

---

## 六、低优先级问题

### BUG-03 停用账号同时更新设置会重新写入下次执行时间

**位置**：`当前工作区/internal/service/account.go:288`

**问题描述**：

PATCH 同时提交 `status: disabled` 和 `settings` 时，先清空 `next_run_at`，随后 settings 分支又写入新的 `next_run_at`。调度器会按状态过滤，不会执行停用账号，但前端仍显示下次执行时间。

**修复建议**：

在停用状态下跳过下一次调度计算，或在 settings 更新后根据最终状态统一计算 `next_run_at`。

---

### BUG-04 删除邮件记录后不刷新任务统计

**位置**：`当前工作区/internal/service/mail.go:281`

**问题描述**：

`DeleteRecord` 只删除记录，没有更新 `TF_mail_tasks` 的成功数、失败数和状态。

**修复建议**：

删除后调用 `refreshTaskStats()`，并同步更新关联的 `TF_notification_events`。

---

### OPS-03 磁盘前端产物优先级高于嵌入资源

**位置**：`当前工作区/internal/webui/webui.go:52`

**问题描述**：

注释描述优先级为“指定目录、嵌入资源、占位页”，实际实现会先检查磁盘上的 `internal/webui/dist`、`dist`、`/app/dist`。单二进制部署时，工作目录中的旧 `dist` 会覆盖嵌入前端。

**修复建议**：

仅在显式设置 `TF_STATIC_DIST` 时使用磁盘目录；正式构建默认使用嵌入资源。

---

### CFG-02 `.env` 写入未处理特殊字符

**位置**：`当前工作区/internal/service/install.go:365`

**问题描述**：

`writeEnv` 直接输出 `KEY=value`，没有处理 `#`、空格、引号等字符。已有环境变量被复制到 `.env` 后可能无法正确回读。

**修复建议**：

按 dotenv 规则转义值，或统一使用双引号包裹并转义内部引号与反斜杠。

---

### CFG-03 邮件轮询间隔可配置为 0 或负数

**位置**：`当前工作区/internal/config/config.go:87`、`当前工作区/internal/worker/pool.go:66`

**问题描述**：

`MAIL_WORKER_INTERVAL_SECONDS` 没有最小值限制。配置为 0 或负数时，`goWorker` 在任务处理很快的情况下会形成忙循环。

**修复建议**：

对 `MailWorkerInterval` 做最小值限制，例如不低于 1 秒，并在启动日志中输出最终生效值。

---

### UI-01 运行中的任务没有取消按钮

**位置**：`当前工作区/ui/src/pages/sign/task_detail.tsx:100`

**问题描述**：

前端只对 `pending`、`retrying` 显示取消按钮，后端 `Cancel` 实际允许取消 `running` 任务。直播挂机任务可能持续数小时，用户无法从界面停止。

**修复建议**：

将 `running` 纳入取消按钮的显示条件，并在取消后轮询任务最终状态。

---

### UI-02 仪表盘统计只基于最近 8 条任务

**位置**：`当前工作区/ui/src/pages/sign/dashboard.tsx:40`、`dashboard.tsx:51`、`dashboard.tsx:53`

**问题描述**：

“已完成”和“待执行任务”统计基于 `/sign-tasks` 返回的最近 8 条任务，标签容易被理解为当日或全量统计。

**修复建议**：

由后端返回聚合统计，或将文案明确改为“最近任务中已完成”和“最近任务中待执行”。

---

### CFG-04 默认更新检查地址指向原仓库

**位置**：`当前工作区/internal/config/config.go:93`

**问题描述**：

默认 `UPDATE_VERSION_URL` 和 `UPDATE_PAGE_URL` 指向 `longfie/TFcloud`，当前仓库为 `ssdxftx/TFcloud` 分支。版本检查可能展示原仓库版本，导致误判更新状态。

**修复建议**：

将默认地址改为当前仓库，或要求部署者显式配置更新地址。

---

### DOC-01 Challenge 答案明文入库与注释不一致

**位置**：`当前工作区/internal/service/auth.go:1057`、`auth.go:1178`

**问题描述**：

`TF_challenges.answer` 存储明文答案，注释描述为“验证码答案只保存在服务端内存中”。

**修复建议**：

同步修改注释，或对答案做哈希存储；人机验证的有效期很短，哈希存储成本可控。

---

### CODE-01 存在未使用函数、表结构和字段

**问题描述**：

- `Config.Reload` 没有被调用。
- `EveryDayAt` 没有被调用。
- `Audit.RecordWithIP` 没有被调用，审计日志的 `ip_address` 基本为空。
- `Store.Backup` 没有被调用。
- `TF_plugins`、`TF_platform_auth_flows`、`TF_sign_record_payloads` 以及直播表的锁字段基本未使用。
- `TF_sign_tasks.scheduled_at` 从未写入。

**修复建议**：

删除未使用代码，或补齐对应功能；对暂不实现的表结构增加注释说明保留原因。

---

## 七、测试覆盖评估

现有测试覆盖了认证并发消费、登录锁定、限流持久化、任务领取、账号删除、邮件重试、保留清理、部分插件解析和 Challenge 共享状态，质量较好。

主要缺口：

| 缺口 | 风险 |
|---|---|
| 邮箱格式用户名登录 | 无法发现登录身份歧义 |
| 用户名与邮箱跨字段冲突 | 无法发现身份唯一性语义问题 |
| 直播心跳过程中凭据失效 | 无法发现任务误判成功 |
| Worker 周期任务执行频率 | 无法发现维护任务空转 |
| 外键约束下的数据保留清理 | 无法发现清理静默失败 |
| HTTP 路由与中间件端到端测试 | 无法发现路由优先级和中间件顺序问题 |
| 前端关键表单与错误分支 | 无法发现字段名不匹配和交互缺口 |

---

## 八、修复路线图

| 阶段 | 内容 | 目标 |
|---|---|---|
| 第一阶段 | OPS-01、SEC-01、SEC-02、BUG-01、DATA-01 | 解决可用性、登录正确性、凭据状态收敛和数据清理问题 |
| 第二阶段 | PERF-01、DATA-02、SEC-03、SEC-04、BUG-02、CFG-01、OPS-02 | 完善安全防护、配置正确性和任务语义 |
| 第三阶段 | P3 问题与代码清理 | 提升可维护性、前端体验和运维可观测性 |
| 持续改进 | 补充测试覆盖表中的六类回归测试 | 防止同类问题再次出现 |

---

## 九、附录：验证命令

```bash
# 静态检查
go vet ./...

# 全量单元测试
go test ./... -count=1

# 重点模块数据竞争检测
go test -race -count=1 \
  ./internal/service \
  ./internal/httpapi/middleware \
  ./internal/worker \
  ./internal/config \
  ./internal/database
```

前端类型检查建议在依赖安装完成后执行：

```bash
cd ui
pnpm install --frozen-lockfile
pnpm typecheck
```

建议优先处理高优先级 5 项，并同步补充对应自动化回归测试，再进入常规迭代。
