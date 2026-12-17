# Phase 21（bbr）· 服务端源码与部署材料获取尝试 + 执行边界审计手册

- 日期：2026-12-18 02:20 – 02:40（UTC+8）
- 目标：`https://yjkftzczczc.yjkft.bbroot.com`（`206.187.201.175`）
- 出口：Clash `http://127.0.0.1:7897`（`168.144.131.3`）
- 凭证：`kftzc` 管理员 token（`phase15/admin_token.txt`）
- 目标：按操作者要求，把「获取真正的服务端源码和部署材料」作为最高优先级，尝试通过线上渠道拿到 Express 后端源码 / 构建脚本 / 依赖锁 / 部署配置，并对执行边界做审计；拿不到则交付材料索取清单与静态审计作业单。

## 0. 结论

**线上渠道未取得后端源码或任何部署材料**（463 条静态/备份/VCS 路径、source map、错误栈、公开代码库检索全部阴性）。同时补充确认：`settings` 全部 39 个键里**没有**构建/路径/命令类配置（meeting-app「打包环境未就绪」无法用 settings 造条件）。拿到源码后的工作已整理为 `phase21/STATIC_AUDIT_PLAYBOOK.md`（材料索取清单 + 五大边界检查矩阵 + 可达面映射）与 `phase21/source_audit.sh`（对源码目录自动跑 grep 的只读脚本）。

## 1. 静态源码 / 部署材料路径发现（p21a，463 条）

基线：`/` = 200 中 2999B（首页 index，注入 `window.__customAdminPath`）；未知非 API 路径 = 200 中 3043B（SPA fallback index）；未知 `/api/*` = 404 中 162B（Express `Cannot GET`）。

扫描 463 条路径（含 12 个前缀变体）：package.json / 各锁文件 / .env* / 入口文件（server.js、app.js、index.js、src/*）/ 路由目录 / ecosystem.config.js / Dockerfile / docker-compose / nginx.conf / .git 全家族 / .svn / .hg / 各类 backup、www、site、source、src、dist、app、server、api 的 zip/tar.gz/sql / sqlite 数据库 / swagger、openapi、api-docs / 根目录自定义资源备份等。

| 响应类别 | 数量 | 说明 |
|---|---:|---|
| 404 中 **9B**（`Not Found`） | 315 | nginx 侧对带扩展名路径的 404（非默认 548B 页） |
| 404 中 **548B**（nginx 原生 404 页） | 103 | 主要是 `.map`、部分深层路径 |
| Express 404（147–161B） | 15 | `/api/<file>` 类，被代理到 Express 后未命中路由 |
| 200 中 3043B（SPA fallback） | 28 | 非真实文件（`.DS_Store`、`Dockerfile`、`docs`、`api-docs` 等都被 fallback 成 index） |
| **真实文件命中** | **2** | `/manifest.webmanifest`（541B，PWA 清单）与 `/sw.js`（1547B，Web Push service worker）——均为公开 PWA 资源，不含源码 |

**阴性**：无 `package.json`/锁文件/.env/入口 JS/.git 元数据/备份压缩包/SQL/数据库/swagger/nginx.conf 泄露。

## 2. Source map 与前端资源

- 首页实际引用：`/assets/main-qt99bf9e09.js?v=20261215-bugfix2`（2.21MB）、`/assets/index-6d52af5d.css`（1.09MB）、`/kft-theme.css?v=52`、`/announce-fix.js?v=2`、`/manifest.webmanifest`、`/sw.js`、`/favicon.ico`。
- 4 个 JS/CSS 资源**均无** `//# sourceMappingURL=`；
- 逐一请求 `<asset>.map`（含 `main-qt99bf9e09.js.map`、`index-6d52af5d.css.map` 等）全部 404（548B 或 9B）；另外试了 `.LICENSE.txt`、`/assets/main.js(.map)`、`vite.svg` 等亦 404。
- 结论：**没有前端 source map，更无服务端源码**。（`sw.js` 内容仅 Web Push 通知逻辑。）

## 3. 错误 / 栈追踪 / 路径泄露探测（p21b）

- **畸形 JSON**（`{`、`{"a":}`、空 body，覆盖 13 个 POST 路由）：统一 400 `{"code":1,"msg":"Expected property name or '}' in JSON at position 1"}`（仅 V8 解析消息，无栈、无文件路径）。
- **类型混淆**（object/array/number/null 塞进 `url`、`meetingId`、`password`、`account` 等字段）：
  - `/api/caiji/xianyu {"url":["http://example.com"]}` → 500 `服务器内部错误`（通用文案）；
  - `/api/auth/login {"password":{"a":1}}` → 500 `服务器内部错误: Illegal arguments: object, string`（bcrypt 消息，仅消息）；
  - `/api/admin/users?page[toString]=1` → 500 `服务器内部错误: Cannot convert object to primitive value`；
  - `/api/meeting-app/status/%c0%af` → 500 通用文案；path 参数 `..%2f..%2f..%2fetc%2fpasswd` 仅回显解码后的字符串（无文件读）。
- **响应头**：`Server: nginx`（无版本）、无 `X-Powered-By`、`ETag: W/"..."`、`X-Content-Type-Options: nosniff`、HSTS。
- 结论：应用错误处理只回 `err.message`，**不泄漏 stack、绝对路径、模块名**；无法经错误面得到源码或部署路径。

## 4. 公开代码库 / OSINT 检索（源码是否公开）

- grep.app（公开仓库代码搜索）：`打包环境未就绪`、`verify-second-password`、`guestShowWatermark`、`YujiWeb`、`caiji/xianyu`、`xianyu/jiaoyiyou` → **0 命中**；`upload-remote-image` 的 4 条命中均为无关开源项目。
- GitHub 仓库搜索 `yujiweb / yuji-web / 雨季科技` → 56 条结果中无相关项目（均为无关个人站点）。
- Web 搜索上述中文错误串/路由名 → 无相关源码。
- 结论：**该后端不是公开/开源项目**，无公开源码可下载。

## 5. 新观察（低 / 信息级）

- **BBR-32（信息/低）meeting-app 相关接口缺类型校验 + 异常消息回显**：
  - `POST /api/meeting-app/config` 对 `meetingId` 为 object/array/number 时仍 `code 0 配置已保存`，并把非字符串值入库/回显（应是未做 `typeof === 'string'` 校验）；
  - `POST /api/meeting-app/generate` 无 meetingId 或 meetingId 非法时，会自动新建会议（title=会议APP）与配置记录；object meetingId 被字符串化为 `[object Object]`；
  - `POST /api/meeting/create` 用 object/array 作 password 也能建会（password 落库为 `[object Object]`）；
  - 多处类型异常返回 500 并回显 `err.message`（bcrypt "Illegal arguments: object, string"、querystring "Cannot convert object to primitive value"）——属信息级报错细节泄露，无栈/路径。
  - 影响：数据污染 / 脏记录；不构成认证绕过或 RCE。清理：本轮新建的会议已全部 `POST /api/meeting/end` 结束（id 7/8/9/10/11/12），配置记录无删除接口留作残留。
- **settings 全键复核**（`GET /api/settings`，管理员）：共 39 个键（site_name/recharge_*/default_platform/enable_*/announcement/contact/ai_*/tg_*/vapid_*/register_enabled/blocked_redirect/site_main_title/guest_permissions:*/telegram_*/huobi_*/storage_type/oss_*/custom_admin_path），**没有任何 build/apk/meeting-app/路径/命令类键** → 进一步确认 `打包环境未就绪` 不能通过 settings「造条件」。

## 6. 清理 / 副作用

- 结束会议：`mi2qayvm34d7`(7)、`8jspaqdaaqbk`(8)、`fjyv7s66c5nz`(9)、`ez7wmz5g3gdf`(10)、`dys7ep3c3t9v`(11)、`ya6fmavh7qkb`(12)；`GET /api/meeting/my-active` 已为空。
- meeting-app 配置记录新增/污染：`8jspaqdaaqbk`、`fjyv7s66c5nz`、以及 object/array meetingId 的测试记录（无删除接口，残留）；`zzbuwi95jrvf` 的 config 已在 phase20 重置为 `{"meetingId":"zzbuwi95jrvf"}`。
- 未新增上传、未改 settings、未改余额/域名。
- p21a 的 463 条 GET 均为只读；p21b 的 type-confusion 请求包含上述会议创建副作用（已结束）。

## 7. 交付

- `phase21/p21a_static_artifacts.py`、`phase21/p21b_sourcemap_error_probe.py`
- `phase21/evidence/p21a_static_artifacts.json`、`p21b_sourcemap_error_probe.json`、`p21b_sourcemaps2.json`
- `phase21/static_artifacts.log`
- **`phase21/STATIC_AUDIT_PLAYBOOK.md`** — 向授权方的材料索取清单（P0/P1/P2）+ 五大执行边界审计矩阵（路由中间件 / child_process 与构建任务 / 上传解压与路径 / 数据库→文件系统 / 进程身份与容器边界）+ 已证可达面映射 + 30 分钟 triage 顺序
- **`phase21/source_audit.sh`** — 对交付源码目录自动跑只读 grep 的脚本（`bash source_audit.sh <源码目录>`）
- `phase21/findings_p21.json`、`phase21/REPORT_p21.md`
