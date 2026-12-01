# 移动云盘（caiyun）签到移植核验报告

| 项 | 内容 |
|---|---|
| 报告日期 | 2026-12-01 |
| 核验对象 | TFcloud `2.0.0-go`（工作树，基线提交 `67d3c0c`）新增的移动云盘签到能力 |
| 上游基准 | `3238614968/caiyun` 提交 `4044ac7`（2026-11-30） |
| 核验方式 | 逐字段静态对照（上游 Go 实现 vs 本地实现），辅以离线单元测试；**未做线上实测** |
| 结论 | 签到本体移植正确；发现 3 处缺陷（已修）与 6 处待定差异；**云朵中心除"签到"外的能力整体缺失**；第 8 章路线的补全已于同日完成，见第 9 章 |

---

## 0. 结论摘要

1. **签到本体（今天签一下）移植正确**：网关、路径、查询串、请求头、鉴权链、设备指纹、响应语义、网络策略 12 项逐条对得上，无功能性偏差。
2. **修复 3 处缺陷**（均由本次核验发现，已改代码并补测试）：
   - 签到「假成功」：只看 `code=0` 不看今日状态是否置位；
   - APP 续期缺租户号 `x-yun-uni`；
   - 风控码表缺上游已知的 `614/615`。
3. **6 处差异未改**（一致性/启发式层面，不影响"今天签一下"），其中 UA 版本内部不自洽（`12.5.4` vs 头里的 `13.2.5.0`）建议优先对齐。
4. **最大缺口不在签到本体，而在云朵中心**：签到拿到的云朵需要 `receiveV3` 领取、任务表 `taskListV3` 还有一批云朵奖励，这两块**没有移植**。它们不属于抢购风控，属真实遗漏。
5. 抢购（抢兑）相关风控——滑块识别、抢购调度、月配额锁、CoC3 WASM、`dev.coc.10086.cn` 的 Chrome_131 TLS 指纹——仍按需求排除，本报告不将其计入遗漏。

---

## 1. 核验方法与限制

**方法**：以上游 `backend/internal/` 为基准，对本地 `internal/caiyun/` 与 `internal/plugins/caiyun.go` 做协议级逐字段对照——URL、查询串、Header 键值、Body 字段与类型、状态码判据、重试与幂等策略、加解密参数、常量。凡结论为"一致"的项都注明了上下游两侧的文件位置，可复核。

**限制**（必须说明）：

- 本机无外网，无法对 `m.mcloud.139.com` 发起真实请求，因此**本报告不含线上行为验证**。所有"一致/不一致"均为静态结论。
- 上游本身也存在"文档/注释与实现不完全同步"的情况（例：GP 网关分域说明与 `NewCaiyunAPI` 的实际取值），核验时以**代码为准**而非注释。
- 加密链路的"正确"以官方数美 SDK 对照向量为准（`internal/caiyun/testdata/official_codec_vectors.json`），不是线上回包。

---

## 2. 移植面

行数为核验时的快照；`receive.go`、`tasks.go` 与插件外壳的变化来自第 9 章的补全。

| 文件 | 职责 | 行数 |
|---|---|---|
| [internal/plugins/caiyun.go](../internal/plugins/caiyun.go) | 插件外壳：凭据解析、会话自举、签到决策、入账环节、错误码映射、凭据回写 | 662 |
| [internal/caiyun/client.go](../internal/caiyun/client.go) | 端点表、请求头装配、重试与熔断、IPv4 优先拨号、Cookie Jar | 708 |
| [internal/caiyun/auth.go](../internal/caiyun/auth.go) | `authorization` 解析、`querySpecToken`、H5 签名、`tyrzLogin`、APP 续期 | 700 |
| [internal/caiyun/device.go](../internal/caiyun/device.go) | 数美 `deviceprofile/v4` 注册、`smid`、Cookie 播种、机型身份 | 325 |
| [internal/caiyun/codec.go](../internal/caiyun/codec.go) | 官方 SDK 编码链（字段改名 → DES → gzip → base64 → AES → hex） | 253 |
| [internal/caiyun/signin.go](../internal/caiyun/signin.go) | `infoV3` / `startSignIn` / 访问埋点预热 / 补签字段 | 240 |
| [internal/caiyun/receive.go](../internal/caiyun/receive.go) | `receiveV3` 逐条领取 + 回读确认 + 领取入口埋点 | 281 |
| [internal/caiyun/tasks.go](../internal/caiyun/tasks.go) | `taskListV3` / `click` / `receiveTask`（纯协议子集） | 417 |
| [internal/caiyun/sdk_config.json](../internal/caiyun/sdk_config.json) | 上游数美 SDK 配置（随前端下发的协议常量） | 163 |

---

## 3. 逐项一致性核验

### 3.1 网关与路径

| 协议点 | 上游 | 本地 | 结论 |
|---|---|---|---|
| 云朵中心网关 | `https://m.mcloud.139.com/ycloud`（`MobileMarketURL`，[caiyun.go:14](../../caiyun/backend/internal/core/api/caiyun.go#L14)） | [client.go:37](../internal/caiyun/client.go#L37) 同值 | 一致 |
| GP 网关用途 | `https://gp.mcloud.139.com/ycloud` 仅用于 GP 任务表/账单/福袋，由 `NewGPSignInAPI` 单独构造（[caiyun.go:30](../../caiyun/backend/internal/core/api/caiyun.go#L30)、[tasklist.go:54](../../caiyun/backend/internal/core/tasks/tasklist.go#L54)）；`NewCaiyunAPI` 仍返回 m 域 | 只实现 m 域，未引入 GP 票通道 | 一致（无遗漏，也无误用） |
| 签到前状态 | `GET /ycloud/signin/page/infoV3?client=app`（[caiyun_signin_tasks.go:48](../../caiyun/backend/internal/core/api/caiyun_signin_tasks.go#L48)） | [signin.go:98](../internal/caiyun/signin.go#L98) | 一致 |
| 签到 | `GET /ycloud/signin/page/startSignIn?client=app`，`WithoutRetries()`（[caiyun_signin_tasks.go:14-20](../../caiyun/backend/internal/core/api/caiyun_signin_tasks.go#L14-L20)） | [signin.go:93-102](../internal/caiyun/signin.go#L93-L102) 同样禁重试 | 一致 |
| 入口页 Referer | `path=newsignin&sourceid=1097&enableShare=1&token=<sso>&targetSourceId=001005`（[caiyun_market.go:26-35](../../caiyun/backend/internal/core/api/caiyun_market.go#L26-L35)） | [client.go:418-431](../internal/caiyun/client.go#L418-L431) 逐参数一致 | 一致 |
| 访问埋点 | `POST /ycloud/visitlog/journaling`，body `module=uservisit&optkeyword=<kw>&sourceid=1097&marketName=sign_in_3`，6 个 `newsignin_index_*` 关键字（[caiyun_market.go:100-121](../../caiyun/backend/internal/core/api/caiyun_market.go#L100-L121)） | [signin.go:23-30](../internal/caiyun/signin.go#L23-L30)、[signin.go:149-157](../internal/caiyun/signin.go#L149-L157) | 一致 |
| 预热触发时机 | 上游在 m 域会先访问入口页再打埋点（GP 域跳过，[caiyun_market.go:67-73](../../caiyun/backend/internal/core/api/caiyun_market.go#L67-L73)） | 签到前显式 `WarmUp()`，与 m 域行为一致 | 一致 |

### 3.2 请求头

| 协议点 | 上游 | 本地 | 结论 |
|---|---|---|---|
| 默认头集合 | `User-Agent`、`Accept: application/json, text/plain, */*`、`Content-Type: application/json;charset=UTF-8`、`x-yun-client-info`、`x-DeviceInfo`、`x-NetType`、`x-requested-with: com.chinamobile.mcloud`、`charset: utf-8`、`deviceId`（[client.go:484-500](../../caiyun/backend/internal/core/http/client.go#L484-L500)） | [client.go:434-447](../internal/caiyun/client.go#L434-L447) 键值一致 | 一致（值差异见 F5） |
| 活动页头 | `User-Agent`、`Accept: */*`、`Origin: https://m.mcloud.139.com`、`X-Requested-With`、`jwtToken`/`jwttoken`、`Referer`（[caiyun_market.go:46-60](../../caiyun/backend/internal/core/api/caiyun_market.go#L46-L60)） | [signin.go:160-173](../internal/caiyun/signin.go#L160-L173) | 一致 |
| 签到中心附加头 | `showLoading: true`、`appVersion: 13.2.5.0`、`activityId: sign_in_3`、`Cache-Control: no-cache`、`deviceId`（[caiyun_market.go:61-73](../../caiyun/backend/internal/core/api/caiyun_market.go#L61-L73)） | [signin.go:176-186](../internal/caiyun/signin.go#L176-L186) | 一致 |
| Header 合并规则 | 先默认后覆盖，`CanonicalHeaderKey` 归一，避免同名头出现两个值（[client.go:530-553](../../caiyun/backend/internal/core/http/client.go#L530-L553)） | [client.go:470-482](../internal/caiyun/client.go#L470-L482) 同策略 | 一致 |

### 3.3 鉴权链

| 协议点 | 上游 | 本地 | 结论 |
|---|---|---|---|
| 出票端点 | `https://orches.yun.139.com/orchestration/auth-rebuild/token/v1.0/querySpecToken`（[app_refresh.go:27](../../caiyun/backend/internal/core/auth/app_refresh.go#L27)） | [auth.go:33](../internal/caiyun/auth.go#L33) | 一致 |
| 出票请求 | `POST {account, toSourceId:"001005"}`，`User-Agent` 为 H5 WebView UA，`Host` 显式，3 次重试、`500ms*i` 退避、不跟随重定向（[app_refresh.go:177-244](../../caiyun/backend/internal/core/auth/app_refresh.go#L177-L244)） | [auth.go:225-273](../internal/caiyun/auth.go#L225-L273) 同结构 | 一致（重定向处理见 F7 附注） |
| 出票响应判据 | `success && !code.failed() && !resultCode.failed()`；`05050006`/`1010010015` → 凭据失效；`code` 兼容字符串/整数（[auth.go:186-238](../../caiyun/backend/internal/core/auth/auth.go#L186-L238)） | [auth.go:192-299](../internal/caiyun/auth.go#L192-L299) | 一致（`4006` 归类见 F6） |
| JWT 登录 | `POST https://m.mcloud.139.com/ycloud/auth-service/auth/tyrzLogin`，body `{token, openAccount:0（数字）, marketName:"sign_in_3", sourceId:"1097"}`（[app_refresh.go:248-300](../../caiyun/backend/internal/core/auth/app_refresh.go#L248-L300)） | [auth.go:302-357](../internal/caiyun/auth.go#L302-L357) | 一致 |
| H5 签名 | `md5(salt + requestId + timestamp + nonce + salt)`，盐 `sekaMdYYLIZfbCfm`，`x-request-id/x-timestamp/x-nonce/x-signature`（[h5_session.go:36-70](../../caiyun/backend/internal/core/auth/h5_session.go#L36-L70)） | [auth.go:361-380](../internal/caiyun/auth.go#L361-L380) | 一致 |
| 时间戳来源 | `GET https://m.mcloud.139.com/ycloud/api/timestamp`，`code==0` 且 `result` 为正整数（[h5_session.go:30-47](../../caiyun/backend/internal/core/auth/h5_session.go#L30-L47)） | [auth.go:36](../internal/caiyun/auth.go#L36)、`serverTimeMillis` | 一致 |
| 票据单次消费 | 每次重试都重新取票，不重放已消费 ticket（[app_refresh.go:248-266](../../caiyun/backend/internal/core/auth/app_refresh.go#L248-L266)） | [auth.go:150-190](../internal/caiyun/auth.go#L150-L190) 每轮重新 `QuerySpecToken` | 一致 |
| APP 续期 | `POST https://user-njs.yun.139.com/user/auth/refreshToken`，AES-192-CBC（PKCS7，`iv||ct` 后 base64），密钥 `2olBaQGYnEKoStYomsd1n7ax`，body 加密 `{"clientType":"414"}`，头含 `okhttp/4.12.0`、`x-svctype/x-nettype/hcy-cool-flag/x-deviceinfo/x-yun-client-info`（[app_refresh.go:20-100](../../caiyun/backend/internal/core/auth/app_refresh.go#L20-L100)、[app_refresh.go:425-478](../../caiyun/backend/internal/core/auth/app_refresh.go#L425-L478)） | [auth.go:411-455](../internal/caiyun/auth.go#L411-L455)、[auth.go:600-638](../internal/caiyun/auth.go#L600-L638) | 一致（`x-yun-uni` 见 F2，已修） |

### 3.4 设备指纹

| 协议点 | 上游 | 本地 | 结论 |
|---|---|---|---|
| 端点/组织 | `https://slw.h5cmpassport.com:9090/deviceprofile/v4`，`organization=FXlyfmWg2AzwbrxDKSv5`，`appId=default`，`encode=5,compress=2`（[device_profile.go:24-27](../../caiyun/backend/internal/core/shumei/device_profile.go#L24-L27)） | [device.go:34](../internal/caiyun/device.go#L34) 及常量 | 一致 |
| 请求体 | `{appId, organization, ep, data, os:"web", encode:5, compress:2}`，`ep = RSA_PKCS1v15(uid)`，`data` 为 SDK 编码串（[device_profile.go:104-140](../../caiyun/backend/internal/core/shumei/device_profile.go#L104-L140)） | [device.go:250-281](../internal/caiyun/device.go#L250-L281) | 一致 |
| 编码链 | 字段改名 → DES(UTF-16 码元) → gzip(OS=3) → base64 → AES-CBC 零填充 → hex + 校验位（[sdk_codec.go](../../caiyun/backend/internal/core/shumei/sdk_codec.go)） | [codec.go](../internal/caiyun/codec.go) | 一致；DES/AES/摘要/字段映射有官方 SDK 向量逐函数校验。整链 `data` 因 Go map 字典序 vs JS 插入序**不**与官方逐字节相同（上游 Go 实现亦然），见 §10.2 |
| `smid` | `yyyyMMddHHmmss + md5(uid) + "00" + md5("smsk_web_"+base)[:14] + "0"`（[device_profile.go:271-275](../../caiyun/backend/internal/core/shumei/device_profile.go#L271-L275)） | [device.go:300-305](../internal/caiyun/device.go#L300-L305) | 一致 |
| `deviceId` 前缀 | 无条件在服务端返回的原始 ID 前加 `B`（[device_profile.go:190-192](../../caiyun/backend/internal/core/shumei/device_profile.go#L190-L192)） | [device.go:242-243](../internal/caiyun/device.go#L242-L243)、`NormalizeDeviceID` | 一致 |
| 机型表 | 10 款自洽 Android 机型（[device_profile.go:36-46](../../caiyun/backend/internal/core/shumei/device_profile.go#L36-L46)） | [device.go:51-70](../internal/caiyun/device.go#L51-L70) 同一批机型 | 一致 |

### 3.5 响应语义与网络策略

| 协议点 | 上游 | 本地 | 结论 |
|---|---|---|---|
| 成功判据 | `code==0 ∥ success ∥ msg=="success"`（[caiyun.go:234-269](../../caiyun/backend/internal/core/api/caiyun.go#L234-L269)） | [signin.go:188-195](../internal/caiyun/signin.go#L188-L195) | 一致 |
| 今日已签 | `todaySignIn` 为主，`cal[].t && cal[].s` 兜底（[caiyun.go:95-105](../../caiyun/backend/internal/core/api/caiyun.go#L95-L105)） | [signin.go:59-69](../internal/caiyun/signin.go#L59-L69) | 一致 |
| 布尔兼容 | `bool/1/"1"/"true"/"yes"`（[caiyun.go:183-200](../../caiyun/backend/internal/core/api/caiyun.go#L183-L200)） | [signin.go:206-225](../internal/caiyun/signin.go#L206-L225) | 一致 |
| 重试 | GET/HEAD/OPTIONS 可重试，变更方法默认不重试（[client.go:736-760](../../caiyun/backend/internal/core/http/client.go#L736-L760)） | [client.go](../internal/caiyun/client.go) `Do` + `WithoutRetries()` | 一致 |
| 变更请求回读 | `startSignIn` 失败后回读 `infoV3` 再下结论（[signin.go:49-62](../../caiyun/backend/internal/core/tasks/signin.go#L49-L62)） | [caiyun.go:390-410](../internal/plugins/caiyun.go#L390-L410) | 一致 |

### 3.6 任务流程

| 步骤 | 上游 | 本地 | 结论 |
|---|---|---|---|
| 1 | 读 `infoV3`；失败只告警 | 失败即返回错误（更严格） | 可接受偏差 |
| 2 | 已签 → 结束（记录下月可领） | `already_done` | 一致 |
| 3 | 睡 1s | 睡 `caiyun_delay_ms`（默认 1000） | 一致 |
| 4 | `startSignIn` | 同 | 一致 |
| 5 | 失败 → 回读确认 → 否则 fail | 同 | 一致 |
| 6 | 成功判据要求今日状态置位 | **已修**，见 F1 | 修复后一致 |
| 7 | 读 `infoV3` 记录余额/待领 | 同 | 一致 |

---

## 4. 发现的问题

### 4.1 已修复

#### F1（功能缺陷）签到"假成功"

- **现象**：原实现只要 `startSignIn` 返回 `code=0` 就记 `succeeded`。
- **上游判据**：必须是 `result.todaySignIn`（或日历当天标记）置位；未置位时要回读 `infoV3` 再确认，仍不置位判失败（[signin.go:72-90](../../caiyun/backend/internal/core/tasks/signin.go#L72-L90)）。
- **后果**：上游软拒绝/幂等返回/风控静默时，观众看到"已签到"但实际漏签。
- **修复**：[caiyun.go:437-459](../internal/plugins/caiyun.go#L437-L459) 增加状态确认，未置位且回读失败即 `failed`，并且不写入 `today_signed` 资料位。

#### F2（功能缺陷）APP 续期缺租户号

- **现象**：`RefreshAuthorization` 的 `userDomainID` 传空串，导致 `x-yun-uni` 为空。
- **上游行为**：把 `userDomainID` 放进 `x-yun-uni`（[app_refresh.go:92](../../caiyun/backend/internal/core/auth/app_refresh.go#L92)），刷新后用 `querySpecToken` 校验才返回。
- **修复**：新增 `caiyun.UserDomainIDFromJWT`（[auth.go:513](../internal/caiyun/auth.go#L513)），从既存 `jwt_token` 的 `sub.userDomainId` 取值（[caiyun.go:308](../internal/plugins/caiyun.go#L308)）；取不到时保持空串（旧行为）。

#### F3 风控码表不全

- **现象**：`caiyunLooksLikeRiskControl` 只有自造关键字与 `2001/2002`。
- **上游已知码**：`614`/`615` 表示"需 App 内领取/验证"（[caiyun_receive_v3.go:184-190](../../caiyun/backend/internal/core/api/caiyun_receive_v3.go#L184-L190)）。
- **修复**：纳入 `614/615`，并标注 `2001/2002` 为无上游依据的历史启发式（[caiyun.go:613-630](../internal/plugins/caiyun.go#L613-L630)）。

### 4.2 未修复差异（需决策）

> 状态更新：F4、F7、F9 已在第 9 章补全；F5、F6、F8 维持现状（理由见对应行的"建议"）。

| # | 差异 | 证据 | 影响 | 建议 |
|---|---|---|---|---|
| F4 | UA 里 `MCloudApp/12.5.4`，上游签到路径 UA 为 `13.2.5`，而 `appVersion` 头是 `13.2.5.0` | [device.go:45](../internal/caiyun/device.go#L45) vs [caiyun.go:18](../../caiyun/backend/internal/core/api/caiyun.go#L18) | 我们内部版本串不自洽 | **建议对齐到 13.2.5**（保留机型） |
| F5 | `x-yun-client-info`/`x-DeviceInfo` 我们填 16 段，上游 `SetClientInfo` 全仓无调用，实际发空串 | [client.go:439-440](../internal/caiyun/client.go#L439-L440) vs [client.go:371](../../caiyun/backend/internal/core/http/client.go#L371) | wire 级差异；我们更自洽但不等价 | 保留；若线上异常，第一手段是切回上游原样 |
| F6 | 出票把 `4006` 也归为凭据失效 | [auth.go:275-278](../internal/caiyun/auth.go#L275-L278) vs [auth.go:41-43](../../caiyun/backend/internal/core/auth/auth.go#L41-L43) | 可能误报"凭据失效" | 可保留（当前只用一个 toSourceId） |
| F7 | 未区分"目标通道不可用"（上游 `SpecTokenError.TargetUnavailable()` 不重试） | [app_refresh.go:222-232](../../caiyun/backend/internal/core/auth/app_refresh.go#L222-L232) | 多几次无效重试 | 建议补 |
| F8 | 续期后未做出票校验，上游刷完先 `querySpecToken` 验过才返回 | [app_refresh.go:118-126](../../caiyun/backend/internal/core/auth/app_refresh.go#L118-L126) | 最坏多一次失败请求 | 可接受 |
| F9 | 未解析 `curMonthBackupTaskAccept`/`curMonthBackupSignAccept` | [caiyun.go:74-88](../../caiyun/backend/internal/core/api/caiyun.go#L74-L88) | 仅影响补签 | 做补签时再补 |

---

## 5. 遗漏清单

### 5.1 云朵中心（签到页）——真实遗漏

上游把"签到页"当成一个任务中心（[TASK_COVERAGE.md:25](../../caiyun/backend/docs/TASK_COVERAGE.md#L25)、[TASK_COVERAGE.md:40](../../caiyun/backend/docs/TASK_COVERAGE.md#L40)）。我们只移植了其中的"签到"动作。

> 状态更新：**P0 与 P1 已在第 9 章补全**；P1 的任务表覆盖面在第 10 章进一步补齐（`beiyong1`、V2 回退、`105`/`478`/`1021`、`doTaskPost`、两次领奖）。P2–P4 仍未做（理由见 9.1）。P0 的"紧迫性"说明保留，作为当时判断依据。

| 优先级 | 能力 | 上游实现要点 |
|---|---|---|
| **P0** | 云朵领取 `receiveV3` | `POST {m}/ycloud/signin/page/receiveV3`，body `{client:"app", cloudId:<recordId>, cloudType, deviceId}` + 头 `isDeviceId:true`；逐条领取、每条回读（[caiyun_receive_v3.go:17-120](../../caiyun/backend/internal/core/api/caiyun_receive_v3.go#L17-L120)）；另有 GP 域聚合版（`cloudType:4`），`614/615` 需 App（[caiyun_receive_v3.go:165-200](../../caiyun/backend/internal/core/api/caiyun_receive_v3.go#L165-L200)） |
| P0（前置） | 领取前埋点 `newsignin_index_receive_type` | `prepareSignInCenterSession(true)` |
| P1 | 签到任务表 | `taskListV3`（`sign_in_3`、`newsign_139mail`），`click?key=task&id=`、`doTaskPost`、`receiveTask`，多步最多 8 轮（[caiyun_signin_tasks.go:180-340](../../caiyun/backend/internal/core/api/caiyun_signin_tasks.go#L180-L340)） |
| P2 | 通知开关 / 云朵数 | `reportAppNoticeStatus`、`currEmailStatus`、`getCloudNum`（[caiyun_notice.go](../../caiyun/backend/internal/core/api/caiyun_notice.go)） |
| P3 | 任务扩展 | `taskExpansion`、`receiveTaskExpansion`（[caiyun_receive.go:99-123](../../caiyun/backend/internal/core/api/caiyun_receive.go#L99-L123)） |
| P3 | 补签/复活 | `receiveRevivalReward`、`multiple`、`curMonthBackup*`（[caiyun_rewards.go:149-173](../../caiyun/backend/internal/core/api/caiyun_rewards.go#L149-L173)） |
| P4 | 上传类/AI 相机/知识库/月上传 | 上游自己标注依赖 App 或真人操作，纯协议收益低 |

**P0 的紧迫性**：签到只负责"把云朵记到账上"，实际入账要再调 `receiveV3`。当前实现只在结果里报"待领取 N"，不领取——用户会看到每天签到成功但余额不涨。

### 5.2 按需求排除（不计入遗漏）

| 能力 | 排除理由 |
|---|---|
| 滑块题解（`core/slider`、`sms/solve`） | 服务抢兑/登录侧人机验证，非签到必需 |
| 抢兑调度 `exchangeV3`、月配额锁、提交栅栏 | 抢购专用 |
| CoC3 WASM 抽奖、`dev.coc.10086.cn` Chrome_131 TLS 指纹 | 抢购专用 |
| 领奖专区 `receivePrizeDetails`、`prizeApi/*` | 抢兑链路 |
| GP 渠道活动（抽抽乐、账单、福袋） | 独立活动，与签到无关 |
| 手机号 + 验证码登录（含第三方接码中转） | 依赖外部付费 SaaS；且服务端 token 单活，登录会作废在用凭据 |

---

## 6. 集成层面核验

| 项 | 位置 | 结论 |
|---|---|---|
| 插件注册 | [cmd/tfcloud/main.go:124](../cmd/tfcloud/main.go#L124) | 已在 `sign.NewRegistry(...)` 中 |
| 平台目录 | [internal/service/platform.go:31](../internal/service/platform.go#L31)、[platform.go:54-56](../internal/service/platform.go#L54-L56)、[platform.go:61](../internal/service/platform.go#L61)、[platform.go:74](../internal/service/platform.go#L74) | 连接方式 `cookie`、字段标签、`List`/`ListDetailed` 均含 `caiyun` |
| 预置行 | [internal/database/schema.sql:435](../internal/database/schema.sql#L435) | `('caiyun','移动云盘','0.1.0','enabled',…)`，幂等 upsert，老库也能补上 |
| 前端名称 | [ui/src/utils/sign.ts:12](../ui/src/utils/sign.ts#L12) | `caiyun: '移动云盘'` |
| 凭据回写白名单 | [internal/service/account.go:443-449](../internal/service/account.go#L443-L449) | `authorization`/`jwt_token`/`jwt_token_expires_at`/`smid` 已加；`device_id` 本就在白名单 |
| 动作码 | [internal/plugins/caiyun.go:32](../internal/plugins/caiyun.go#L32) | `daily_sign`，与其它插件一致 |
| 刷新接口 | [internal/plugins/caiyun.go:72](../internal/plugins/caiyun.go#L72) | 实现 `sign.RefreshingValidator`，签名与 [internal/sign/sign.go:139](../internal/sign/sign.go#L139) 匹配 |
| 记录状态 | `succeeded`/`already_done`/`failed` | 与 [internal/service/task.go:1066-1075](../internal/service/task.go#L1066-L1075) 的计数逻辑吻合；`failed` 会计入失败并避免写 `today_signed` |

---

## 7. 验证证据

### 7.1 用例清单（核验时 47 个，第一轮补全后 67 个见 9.3，第二轮补齐后 81 个见 10.4）

| 包 | 文件 | 用例数 | 覆盖 |
|---|---|---|---|
| `internal/caiyun` | [codec_test.go](../internal/caiyun/codec_test.go) | 5 | 官方 SDK 向量：DES/AES/校验/字段映射/整链往返 |
| `internal/caiyun` | [device_test.go](../internal/caiyun/device_test.go) | 8 | 注册成功/失败、`B` 前缀、`smid`、UA 与 clientInfo 同源、Cookie 播种 |
| `internal/caiyun` | [auth_test.go](../internal/caiyun/auth_test.go) | 10 | `authorization` 解析（冒号/竖线/过期）、出票错误码、H5 签名、JWT 过期、续期加解密 |
| `internal/caiyun` | [signin_test.go](../internal/caiyun/signin_test.go) | 9 | 状态解析、错误码保留、HTTP 错误、`startSignIn` 不重试、预热只打一次、熔断 |
| `internal/plugins` | [caiyun_test.go](../internal/plugins/caiyun_test.go) | 15 | 见下表 |

插件层 15 个用例：元数据、签到成功、已签到、超时回读、风控映射、校验时注册设备、复用既有设备、缺 `authorization`、凭据失效、APP 续期、业务错误映射、脱敏与外部 ID、**新增**：`code=0` 但未置位→失败、未置位但回读已签→成功、续期 `x-yun-uni` 取值。

### 7.2 执行结果

```text
gofmt -l internal/                      # 无输出
go vet ./...                            # 通过
go test ./...                           # ok tfcloud/internal/caiyun / plugins / sign
```

### 7.3 环境限制

本机无外网，Go module proxy 不可达，**全仓 `go build ./...` 未能在本机执行**。新增代码与其依赖（`internal/sign`、`plugins/util.go`）被抽取到隔离模块中做 `vet`/`test`，全部通过。请在联网环境补跑一次：

```bash
cd work/TFcloud
go build ./...
go test ./internal/caiyun/ ./internal/plugins/ -count=1
```

---

## 8. 建议路线

1. **补云朵领取（P0）**：`daily_sign` 成功后自动 `receiveV3`，失败只降级为提示、不改签到结论；顺带补 `newsignin_index_receive_type` 埋点。这也正好填上"待领取 N 却从不领取"的体验缺口。
2. **收敛一致性（F4）**：UA 版本对齐 13.2.5，让 UA / `appVersion` 头 / clientInfo 三者不再互相矛盾。
3. **评估任务表（P1）**：`taskListV3` + `click`/`doTaskPost`/`receiveTask`，工作量约为签到本体的 3–5 倍，且部分子任务依赖 App 真实行为，建议只做"能纯协议完成"的子集。
4. **可选**：F7（通道不可用不重试）、F9（补签字段）。

---

## 9. 补全记录（本轮，2026-12-01）

按第 8 章路线补全，代码、测试、文档同步更新。

| 项 | 状态 | 落地位置 | 实现要点 |
|---|---|---|---|
| **P0** 云朵领取 | 已补 | [receive.go](../internal/caiyun/receive.go) | `receiveV3` 逐条领取 + 每条回读 `infoV3`；带 `isDeviceId:true`；`cloudType!=0` 与重复 ID 跳过；`614/615` 归因「需 App 领取」；单次上限 200 条；回包 `receive/total` 与余额变化对不上只记「待确认」 |
| **P0 前置** 领取埋点 | 已补 | `Client.PrepareReceive` | 入口页 + 6 条常规埋点 + `newsignin_index_receive_type`；同一客户端实例只补一次 |
| **P1** 任务表（纯协议子集） | 已补 | [tasks.go](../internal/caiyun/tasks.go) | `taskListV3`（`sign_in_3` + `newsign_139mail`）/`click`/`receiveTask`；按 `stepTypeSet` 白名单只推进 `click`/`sendcloud`/`finish`，出现其它步骤整条跳过并计入 `Skipped`；每轮点击后回读，最多 8 轮、连续 3 轮无进展即放弃；`587/588` 只认 `state=FINISH` |
| **F4** UA 版本 | 已修 | [device.go:45](../internal/caiyun/device.go#L45) | `appVersionUA = "13.2.5"`，UA / `appVersion` 头 / `clientVersion` / `clientInfo` 四者同源 |
| **F7** 通道不可用 | 已修 | [auth.go](../internal/caiyun/auth.go) | 新增 `ErrTicketTargetUnavailable`：`code=1010000500` 或 `resultCode=05010048`（且外层 code 未失败）时立即返回、不重试，也不会被误判成凭据失效；插件映射为 `CAIYUN_CHANNEL_UNAVAILABLE`（503，可稍后重试） |
| **F9** 补签字段 | 已修 | [signin.go](../internal/caiyun/signin.go) | 解析 `curMonthBackupTaskAccept`/`curMonthBackupSignAccept`，新增 `SignInResult.BackupAvailable()`；账号资料里展示 `backup_available`。**本轮不做补签动作** |
| 插件接线 | 已完成 | [caiyun.go](../internal/plugins/caiyun.go) | 签到结论确定后才进入账环节；两段失败只追加提示与 `Metrics`，**不改 `Status`**；新增设置 `caiyun_claim`、`caiyun_tasks`（均默认 `true`）；版本 `0.1.0 → 0.2.0` |

### 9.1 仍然没做的

| 项 | 原因 |
|---|---|
| P2 通知开关 / 云朵数 / 邮箱状态（`reportAppNoticeStatus`、`currEmailStatus`、`getCloudNum`） | 纯查询接口，与签到入账无关，收益低 |
| P3 任务扩展翻倍（`taskExpansion`/`receiveTaskExpansion`）、补签复活（`receiveRevivalReward`/`multiple`） | 依赖额外活动上下文（`acceptDate`、当月漏签状态），且上游对这些入口的可用性判断本身不稳定 |
| P4 上传类 / AI 相机 / 知识库 / 月上传 | 上游自己也标注依赖 App 或真人操作，纯协议收益低 |
| 5.2 列出的抢兑链路 | 按需求排除（滑块、抢购调度、CoC3 WASM、Chrome TLS、领奖专区、GP 渠道活动） |

### 9.2 行为变化（升级需注意）

1. 签到成功或今日已签到后，会再发两组请求（领云朵、任务表）。两者都会**真实改变上游状态**，可用 `caiyun_claim` / `caiyun_tasks` 关掉。
2. 云朵余额与待领数改由领取接口回读值覆盖签到快照，因此资料里的 `cloud_total` 可能比签到返回时更高。
3. 新增错误码 `CAIYUN_CHANNEL_UNAVAILABLE`：属**可重试的临时状态**，不要据此让用户重取 `authorization`。
4. 版本号与 `schema.sql` 预置行同步到 `0.2.0`（幂等 upsert，老库自动跟上）。

### 9.3 用例

| 包 | 文件 | 顶层用例 | 覆盖 |
|---|---|---|---|
| `internal/caiyun` | [receive_test.go](../internal/caiyun/receive_test.go) | 7 | 逐条领取与回读、聚合/重复跳过、余额不一致、614/615、状态读不到时不发领取、领取埋点只打一次、预热开关生效 |
| `internal/caiyun` | [tasks_test.go](../internal/caiyun/tasks_test.go) | 8 | `taskListV3` 解析与业务失败、点击键白名单、完成判据、回读确认完成、跳过真实行为、无进展放弃、`receiveTask` 领奖范围 |
| `internal/plugins` | [caiyun_test.go](../internal/plugins/caiyun_test.go) | 19（+4） | 新增：签到后自动领云朵、领取失败不改签到结论、任务表推进、设置可关闭入账环节 |
| `internal/caiyun` | [auth_test.go](../internal/caiyun/auth_test.go) | 11（+1） | 新增：通道不可用不重试且不误判凭据失效 |
| `internal/caiyun` | [signin_test.go](../internal/caiyun/signin_test.go) | 9 | 扩展：补签字段解析 |

合计 **67 个顶层用例**（原 47 + 新增 20；第 10.4 节补齐后为 81）。执行结果：

```text
gofmt -l internal/    # 无输出
go vet ./...          # 通过
go test ./...         # ok caiyun / plugins / sign
```

> 与 7.3 节相同的限制：本机无外网，全仓 `go build ./...` 与线上请求仍未执行，上述结果来自隔离模块（`internal/sign` + `internal/caiyun` + `internal/plugins/{util,caiyun}`）。请在联网环境补跑第 7.3 节的命令。

---

## 10. 二次核验与任务表补齐（2026-12-02）

第二轮独立核验（重新拉取上游 `4044ac7` 全量源码逐函数对照 + 实跑用例）的结论是：
登录、设备指纹、签到本体、领云朵与上游一致；**任务表只覆盖了纯协议子集**，且文档里
两处"逐字节"表述与实现不符。本章记录发现与补齐结果。

### 10.1 本轮补齐项

| 项 | 状态 | 落地位置 | 实现要点 |
|---|---|---|---|
| `105` 绑定公众号专用键 | 已补 | [tasks.go](../internal/caiyun/tasks.go) `ClickKeys` | 只发 `wechatbinding`；任务 `stepTypeSet` 含 `wechatbinding` 时发 `task,wechatbinding`（上游 [tasklist.go:1142-1147](../../caiyun/backend/internal/core/tasks/tasklist.go#L1142-L1147)） |
| `478` 随机云朵专用键 | 已补 | 同上 | `currstep==0` 发 `randomCloudTask`，之后回到 `task`（上游 [tasklist.go:1167-1172](../../caiyun/backend/internal/core/tasks/tasklist.go#L1167-L1172)） |
| `1021` 内置跳过 | 已补 | `taskBuiltinSkipIDs` | 不再发通用点击（上游 [tasklist.go:29-31](../../caiyun/backend/internal/core/tasks/tasklist.go#L29-L31)），领奖位仍然领 |
| `beiyong1` 临时任务组 | 已补 | `TaskListV2` + `fetchAllTasks` | V3 成功后必读，同 ID 以临时组状态为准（上游 [tasklist.go:886-897](../../caiyun/backend/internal/core/tasks/tasklist.go#L886-L897)） |
| V3 失败回退 V2 五组 | 已补 | `fetchAllTasks` | `beiyong1/cloudEmail/time/day/month`（上游 [tasklist.go:69](../../caiyun/backend/internal/core/tasks/tasklist.go#L69)、[:905-923](../../caiyun/backend/internal/core/tasks/tasklist.go#L905-L923)）；邮箱渠道失败仍只影响自己 |
| `doTaskPost` 设备注册 | 已补 | `Client.RegisterTaskDevice` | 每轮任务表开头 `POST {m}/ycloud/signin/page/doTaskPost {client:"app",deviceId}`（上游 [caiyun_signin_tasks.go:248-283](../../caiyun/backend/internal/core/api/caiyun_signin_tasks.go#L248-L283)）；失败只记提示，不阻断 |
| 动作后二次领奖 + 任务云朵回收 | 已补 | `RunTaskTable` + 插件 `postSignSteps` | 领奖 → 推进 → 再领奖（上游 [tasklist.go:129-138](../../caiyun/backend/internal/core/tasks/tasklist.go#L129-L138)）；任务表跑完再调一次 `ClaimCloud`，把任务产生的云朵当天入账（上游 [tasklist.go:367-377](../../caiyun/backend/internal/core/tasks/tasklist.go#L367-L377)） |
| 轮间等待递增 | 已修 | `advanceTask` | `1.5s + 停滞轮数×1s`（上游 `waitForTask`，[tasklist_steps.go:88](../../caiyun/backend/internal/core/tasks/tasklist_steps.go#L88)）；测试可用 `TaskOptions.StallStep` 压到毫秒 |
| 出票禁跟随重定向 | 已修 | `Client.Do` + `WithoutRedirects()` | 3xx 原样返回（上游 `corehttp.WithoutRedirects()`，[app_refresh.go:210](../../caiyun/backend/internal/core/auth/app_refresh.go#L210)），`auth.go` 的重定向判据因此可达 |

### 10.2 文档口径修正

| 原表述 | 实际情况 | 处理 |
|---|---|---|
| "与上游 `fp.min.js` 逐字节对齐"（README）、"官方 SDK 向量逐字节比对"（§3.4）、"逐字节校验"（包 README） | 只有 DES/AES/摘要/字段映射是逐函数对齐；整链 `data` 的键序是 Go 字典序，官方是 JS 插入序，同输入下密文不同（实测 960 hex vs 928 hex） | 三处改为"逐函数校验 + 整链明文 golden"，并新增 `TestEncodeSDKDataPlaintextGolden` 钉住明文形态与 gzip 头 |
| 上游 Go 实现同样用 `map` 序列化 | 是 | 属上游既有行为，不是移植缺陷；服务端解析 JSON 后重算 `tn`，与键序无关 |

### 10.3 仍然不补

| 项 | 原因 |
|---|---|
| 上传类（106/110/113/522/614/615/1080/1081）、AI 类（1057/1028/585/616/618…）、分享 434、云笔记 107、回忆相册 587 | 需要真实用户行为，纯协议收益为零；`587/588` 的完成判定仍按 `state=FINISH` 处理 |
| `409` 的上传驱动部分 | 上游先上传一次再登记 `task/task2`；移植只发点击，属存疑差异，未补 |
| `1003`/`1005` 等专用键（`openAppPush`/`task2`） | 这些任务本身依赖上传/AI 回调，键发出去也拿不到收益 |
| `CAIYUN_TASKLIST_SKIP_IDS` 环境变量 | 配置项而非协议能力；如需可按插件设置实现 |
| 邮箱渠道旧版 `/signin/task/taskList` 回退 | 上游在 `newsign_139mail` 的 V3 失败时会再试旧接口（[tasklist.go:925-943](../../caiyun/backend/internal/core/tasks/tasklist.go#L925-L943)）；移植只跳过邮箱渠道，主渠道不受影响 |
| 补签动作（`receiveRevivalReward`/`multiple`）、任务扩展翻倍（`taskExpansion`） | 与 §9.1 一致：依赖额外活动上下文，上游入口可用性本身不稳定；补签字段仍只做展示 |

### 10.4 用例

| 包 | 文件 | 顶层用例 | 本轮新增覆盖 |
|---|---|---|---|
| `internal/caiyun` | [tasks_test.go](../internal/caiyun/tasks_test.go) | 15 | 专用键（`105`/`wechatbinding`/`478`）、`1021` 只领不点、`beiyong1` 合并与状态覆盖、V3 失败回退五组、`doTaskPost` 每轮一次、动作后二次领奖 |
| `internal/caiyun` | [codec_test.go](../internal/caiyun/codec_test.go) | 6 | 整链明文 golden + gzip 头 |
| `internal/plugins` | [caiyun_test.go](../internal/plugins/caiyun_test.go) | 20 | 任务云朵在任务表之后被回收并写回余额 |

合计 **81 个顶层用例**（`internal/caiyun` 56 + `internal/plugins` 仅 caiyun 20 + `internal/sign` 5）：

```text
gofmt -l internal/    # 无输出
go vet ./...          # 通过
go test ./...         # ok caiyun / plugins / sign
```

### 10.5 行为变化（升级需注意）

1. 每轮任务表多 1 次 `doTaskPost`、多 1 次 `taskListV2`（`beiyong1`）；V3 失败时改为读五组 V2 而不是整轮报错。
2. 同时开启 `caiyun_claim` 与 `caiyun_tasks` 时，签到后会领两次云朵（第二次通常为空，只在任务产生云朵时有实际动作）。`caiyun_claim=false` 时任务奖励（`receiveTask`）仍照常领，与之前一致，只是不再回收待领云朵。
3. `1021` 不再被点击（领奖位仍领）。
4. 出票请求不再跟随 3xx：遇到重定向直接失败，与上游一致。
5. 任务推进的轮间等待从固定 1.5s 变为 `1.5s + 停滞×1s`，停滞场景最多多等 3s。

## 附录 A：关键常量对照

| 常量 | 上游取值 | 本地取值 | 一致 |
|---|---|---|---|
| `sourceid` | `1097` | `1097` | 是 |
| `targetSourceId` | `001005` | `001005` | 是 |
| `marketName` | `sign_in_3` | `sign_in_3` | 是 |
| `clientVersion` | `13.2.5` | `13.2.5.0`（`appVersion` 头） | 是（见 F4） |
| 数美 `organization` | `FXlyfmWg2AzwbrxDKSv5` | 同 | 是 |
| 数美 `appId` | `default` | 同 | 是 |
| 续期 AES 密钥 | `2olBaQGYnEKoStYomsd1n7ax` | 同 | 是 |
| 续期设备号 | `1E58F2CE422EB2234BB8795E316BD44B` | 同 | 是 |
| H5 签名盐 | `sekaMdYYLIZfbCfm` | 同 | 是 |
| 数美公钥 | 1024-bit RSA（随 SDK 下发） | 同 | 是 |

> 以上密钥/盐均为移动云盘客户端协议里的公开常量（随前端 JS 下发），不是项目自有凭据。

## 附录 B：复核命令

```bash
# 上游：签到动作与状态判据
sed -n '14,120p' ../caiyun/backend/internal/core/api/caiyun_signin_tasks.go
sed -n '30,114p' ../caiyun/backend/internal/core/tasks/signin.go

# 上游：请求头与预热
sed -n '20,121p' ../caiyun/backend/internal/core/api/caiyun_market.go
sed -n '484,560p' ../caiyun/backend/internal/core/http/client.go

# 上游：鉴权链与续期
sed -n '177,300p' ../caiyun/backend/internal/core/auth/app_refresh.go
sed -n '411,478p' ../caiyun/backend/internal/core/auth/app_refresh.go

# 本地：签到决策与错误映射
sed -n '325,460p' internal/plugins/caiyun.go
sed -n '160,230p' internal/caiyun/signin.go
```
