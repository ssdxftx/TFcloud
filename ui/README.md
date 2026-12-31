# TFcloud 管理台前端

TFcloud 管理台前端使用 React 19、TypeScript、Vite、Tailwind CSS、HeroUI 和 React Router 构建，与仓库根目录的 Go 后端 API 配合提供签到管理体验。

## 产品特性

- 用户注册、用户名/邮箱登录和邮箱验证码登录（QQ 快捷登录已停用）。
- 平台账号绑定、凭据验证、签到任务创建和执行记录查看。
- 管理员后台、用户管理、平台账号管理、任务筛选、日志审计和邮件设置。
- 版本信息、程序说明和站点版权信息展示（由管理后台配置）。
- 响应式布局，支持桌面端和移动端访问。

## 技术栈

- React 19
- TypeScript
- Vite 6
- HeroUI
- Tailwind CSS
- React Router 7
- Axios
- pnpm

## 本地运行

先启动监听 `127.0.0.1:8787` 的 Go 后端（仓库根目录执行 `make run`），然后执行：

```bash
pnpm install
pnpm dev
```

开发服务器会将 `/api`、`/health` 和 `/.well-known` 请求代理到后端。

## 构建生产版本

```bash
pnpm install --frozen-lockfile
pnpm build
```

`pnpm build` 会先执行 TypeScript 类型检查，再输出到 `dist/`。单二进制部署时由仓库根目录的 `make build` 使用 `-tags embedui` 嵌入前端；独立 Nginx 部署请将 `/api/`、`/health/` 和 `/.well-known/` 反向代理到 Go 后端，并保持浏览器页面与 API 同源（登录态使用 HttpOnly Cookie + CSRF Cookie，不支持跨源 Cookie）。

## 版权信息

程序及站点版权信息由管理后台「站点设置」配置；上游作者署名与许可证见仓库根目录的 `LICENSE`、`NOTICE` 和 `README.md`。
