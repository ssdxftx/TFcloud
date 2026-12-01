# 移动云盘签到协议层（internal/caiyun）

这个包只做一件事：把移动云盘（139 云盘 / m.mcloud.139.com）**签到页的完整入账流程**
跑通——签到、领云朵、可协议完成的任务表，以及上游要求的风控配套。它不依赖数据库、
日志、配置，全部输入通过参数传入，方便单测和复用。

## 链路

```
authorization ──querySpecToken──> 一次性 SSO 票据 ──tyrzLogin──> m 域 JWT
       │                                                          │
       └── 数美 deviceprofile/v4 ──> deviceId + smid ─────────────┘
                                                                  ↓
   访问埋点预热 ──> infoV3 ──> startSignIn ──> infoV3（复核）
                                            │
                                            ├──> receiveV3（逐条领云朵）──> infoV3（逐条复核）
                                            └──> taskListV3 ──> click ──> 回读 ──> receiveTask
```

| 文件 | 职责 |
|---|---|
| `codec.go` | 官方 SDK 的 `encode=5/compress=2` 编码链：字段改名 → DES → gzip → base64 → AES-CBC → hex |
| `device.go` | 设备指纹注册、`smid` 生成、`.thumbcache_*` 与 `smidV2` cookie 播种、机型身份（UA / clientInfo） |
| `auth.go` | authorization 解析、出票、H5 签名头、`tyrzLogin`、APP `refreshToken` 刷新 |
| `client.go` | 请求头装配、按域选 JWT、重试策略、熔断、IPv4 优先拨号 |
| `signin.go` | `infoV3` / `startSignIn` / 访问埋点预热 |
| `receive.go` | `receiveV3` 逐条领云朵 + 逐条回读确认 + 领取入口埋点 |
| `tasks.go` | `taskListV3` / `click` / `receiveTask`：只做纯协议能完成的任务子集 |

## 几个刻意的取舍

1. **`startSignIn` 绝不重试。** 它虽然是 GET，但会改变服务端状态；超时无法区分「没发出去」
   与「已经签了」。`Client.Do` 只对 GET/HEAD/OPTIONS 自动重试，签到页额外加了 `WithoutRetries()`。
   同理，`receiveV3`、`click`、`receiveTask` 这些变更请求全部显式不重试。
2. **设备身份一套到底。** UA、`x-yun-client-info` 第 7 段、`deviceId` 头、`.thumbcache_*` cookie
   都来自同一个 `DeviceIdentity`，不再出现「头里报 A 设备、cookie 报 B 设备」的矛盾。
3. **设备注册失败不阻塞签到。** 拿不到 deviceId 时退回本地生成的合法格式 ID 继续跑，
   结果里标注「设备指纹注册降级」，避免一次第三方抖动导致整天空签。领取是例外：
   没有 deviceId 就明确不领，因为 `isDeviceId:true` 的语义就是「这是真实 App 设备」。
4. **领取逐条回读，不信任 `code=0`。** 每领一条都重新读 `infoV3`，要求「记录从待领列表消失」
   且「回包 receive/total 与余额变化一致」才算到账；对不上一律只记「待确认」。
5. **任务表只做纯协议子集。** 任务的 `stepTypeSet` 里出现 click/sendcloud/finish 以外的步骤
   （上传、AI、邮箱回调…）说明必须真实用户行为推进，整条跳过并计入 `Skipped`，
   不发通用点击——既无效，也会污染上游计数。
6. **抢兑链路不在这里。** 滑块题解、抢购调度、CoC3 WASM、Chrome TLS 指纹都属于抢兑，
   与签到无关，没有移植。

## 测试数据来源

`testdata/official_codec_vectors.json` 与 `sdk_config.json` 来自上游活动页随包下发的
`fp.min.js`（数美 SDK 3.0.0）的协议常量与函数输出，只包含虚构文本和固定测试 UID，
没有任何账号、Cookie、设备 ID 或会话密钥。`codec_test.go` 用它逐字节校验
DES / AES / 摘要 / 字段映射，并验证我们生成的密文能被同一套协议解回官方对象。
