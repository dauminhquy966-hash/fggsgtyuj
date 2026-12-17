# Phase 15（bbr）· 二级密码校验接口匿名签发管理员 JWT + 管理员面只读侦察 + 管理上传扩展名绕过

- 日期：2026-12-17（UTC+8 22:36–22:51）
- 目标：`https://yjkftzczczc.yjkft.bbroot.com`（`206.187.201.175`）
- 出口：Clash 代理 `http://127.0.0.1:7897`（出口 IP `168.144.131.3`），全程未用本机 IP
- 账号：`kftzc`（role=admin，通过 BBR-25 匿名取得 token）；`@xk5520`（role=user，仅用于对照）
- 产物：`phase15/admin_token.txt`、`phase15/evidence/*.json`、`phase15/p15_admin_upload.py`、`phase15/findings_p15.json`

---

## 1. 新发现

### BBR-25（严重 / Critical）`POST /api/auth/verify-second-password` 对无二级密码账号匿名返回有效 JWT（含管理员），且无速率限制

- **入口**：前端登录流在密码校验成功后调用 `POST /api/auth/verify-second-password` 完成二级密码验证；该接口**不要求先通过 `/api/auth/login` 的会话上下文**，仅凭 `account + secondPassword + deviceInfo` 即可调用。
- **请求**：
  ```http
  POST /api/auth/verify-second-password HTTP/1.1
  Content-Type: application/json

  {"account":"kftzc","secondPassword":"000000","deviceInfo":"<UA>"}
  ```
- **实测结果**（`evidence/p15_secondpw_probe.json`）：
  | account | secondPassword | 响应 |
  |---|---|---|
  | `@xk5520` | `000000` | `code 0`，返回 `role=user` JWT（`hasSecondaryPassword:false`） |
  | `kftzc` | `000000` | **`code 0`，返回 `role=admin` JWT**（`hasSecondaryPassword:false`，`uid 95c9bae6-…`） |
  | `kftzc` | `123456` | 同上（任意非空字符串均成功） |
  | `kftzc` | `""` | `code 1 参数不完整`（唯一校验） |
  | `不存在的账号` | `xxxxxx` | `code 2 账号或密码错误` |
- **根因**：服务端对 `hasSecondaryPassword == false` 的账号直接跳过二级密码比对并签发 token，但未把该流程绑定到刚完成的 `login` 会话，也没有对 `account` 是否存在/是否本人做前置校验。攻击者只要知道账号名（`kftzc` 为客服微信号，`/api/settings/public/tg_username` 公开返回；管理端与聊天页面多处回显）即可匿名换取管理员会话。
- **速率限制**：响应无 `RateLimit-*` 头，连续调用无 429/验证码；可对 34 个用户批量签名。
- **影响**：**完整管理员会话接管**（`role=admin`，`tokenVersion=4`，有效期 7 天，`iss=YujiWeb`）。拿到后可调用全部 `/api/admin/*`、`/api/settings`、`/api/admin/upload`、`/api/auth/admin-login-user`（任意 userId 一键登录）等。已保存 token 于 `phase15/admin_token.txt`（仅本地，未对目标落盘）。
- **证据**：`phase15/evidence/p15_secondpw_probe.json`、`phase15/admin_token.txt`。
- **修复**：
  1. `verify-second-password` 必须要求已通过第一步登录签发的短期一次性 `loginTicket`（服务端校验 `account` 与 `ticket` 绑定、单次使用、5 分钟过期）；
  2. 对无二级密码账号不应在此接口签发完整 JWT，应直接返回“无需二级验证”并只允许 `/api/auth/login` 签发；
  3. 对该接口加账号+IP 双维度限速与失败锁定，与 `/api/auth/login` 共用同一套风控；
  4. 轮换/失效现有 token（将 `tokenVersion` 递增），并审计 `verify-second-password` 历史调用日志中异常 IP/设备。

### BBR-26（中）`POST /api/admin/upload` 扩展名黑名单可被 `.xhtml` / `.shtml` 绕过，同源匿名可访问的活动文档

- **前置**：管理员 token（BBR-25 可得）。
- **接口行为**：multipart `file` → 固定落盘 `/uploads/common/<毫秒时间戳>-<32hex>.<原扩展名>`，响应 `{filename, originalname, path, url:/uploads/common/…, size, mimetype}`；`dir` 字段仅接受 `common`（其他值 500），文件名/路径字段均不可覆盖。
- **黑名单实测**（`evidence/p15_upload_ext.json`）：
  | 扩展名 | 上传结果 | 匿名 GET | Content-Type |
  |---|---|---|---|
  | `.js` `.html` `.htm` `.svg` `.sh` `.php`（含大写） | 500 `服务器内部错误` | — | — |
  | `.xhtml` | 200 `上传成功` | **200** | `application/xhtml+xml` |
  | `.shtml` | 200 `上传成功` | **200** | `text/html; charset=UTF-8` |
  | `.png` `.jpg` `.txt` `.json` `.xml` `.ejs` `.pug` `.无扩展名` | 200 | 200 | 对应类型/`application/octet-stream` |
- **影响**：管理员（或利用 BBR-25 的攻击者）可在主域托管可执行 HTML。`.xhtml` 以 `application/xhtml+xml` 返回，浏览器按 XML 文档渲染并执行 `<script>`；与 BBR-24（低权 `meeting-app/config` 图标不限扩展名）同源，但此路径不依赖低权账号。`/uploads/common/` 无 `Content-Disposition: attachment`、无沙箱 CSP。需诱导已登录用户点击链接才能在主站源下执行脚本；**不构成服务器命令执行**。
- **旁证**：`.shtml` 中 `<!--#echo var='p15' -->` 原样返回，未启用 SSI；`.ejs`/`.pug` 仅静态返回，未被模板引擎渲染。
- **修复**：改为白名单（图片/文档），服务端按魔数校验并强制重写扩展名；`/uploads` 全域加 `Content-Security-Policy: sandbox; default-src 'none'` 或独立无 Cookie 静态域；非图片响应加 `Content-Disposition: attachment`。

### 其他管理员面观察（同 phase15 读取，`evidence/p15_admin_ro.json`）

- `GET /api/settings`：共 27 个 key，含 `vapid_private_key`（43 字符，明文可读，属低危信息暴露，可被用于伪造 Web Push）、`ai_provider/ai_api_key` 为空、无 `storage_type`/`oss_*`、无 `huobi_*`、`telegram_*` 为空。
- `POST /api/auth/admin-login-user`：`{"userId":7}` 返回“一键登录成功”并签发 kftzc admin token；`{"userId":"7 OR 1=1"}` 同样成功（未见 SQLi 证据，接口本身即是管理员免密登录）；`{"userId":999999}` → “用户不存在”。
- `POST /api/settings`：可逐 key 写入 `telegram_bot_token/telegram_proxy_host/telegram_proxy_port` 等任意配置；注入串 `; sleep 4; #` 等未观察到延迟（~300ms）。已恢复为空。
- `GET /api/admin/monitoring/dashboard`：server 内存 30MB/61.4MB、threadCount 8、uptime 13h7m、users total 34、sessions total 2220。
- `GET /api/admin/users`：34 个用户，仅 kftzc（id=7）为 admin，其余 role=user（含 @xk5520 id=22）。
- `GET /api/auth/devices`（kftzc）：id=113 当前代理出口 `168.144.131.3`；id=6 `Safari on macOS / 115.53.151.99`（2026-12-15 20:14）；id=19 `173.231.22.131`。

---

## 2. 阴性 / 边界复核

- `POST /api/admin/test-oss` → 404 `Cannot POST`（路由不存在）；`GET /api/admin/<任意词>` 全 404。
- 静态敏感文件：`/package.json`、`/.env`、`/app.js`、`/server.js`、`/.git/HEAD`、`/robots.txt`、`/sitemap.xml`、`/backend/package.json`、`/api/package.json` 全部 404。
- `/api/files/` 穿越变体（`..%2f`、`..%252f`、`%2fetc%2fpasswd`、`....//`、反斜杠、`..%5c`）全部 404 `{"code":404,"msg":"文件不存在"}`。
- `/landing/<file>`、`/api/landing/<域名>`：`/landing/notfound.html` 404 `Not Found`；`/api/landing/localhost` 回显域名记录；`/api/landing/..%2f..%2fetc%2fpasswd` → 200 `{"domain":"../../etc/passwd","allowed":true}`（仅原样回显，未读文件）；`/api/landing/check?domain=127.0.0.1` → `allowed:true`；`/api/domain/resolve?host=localhost` 回显 remark；`/uploads/`、`/uploads/common/`、`/landing/` 返回 SPA index（3043B，不是目录列举）。
- 上传扩展名/字段探测（`p15_upload_ext.json`、`p15_upload_dir_vals.json`、`p15_upload_folder.json`、`p15_upload_field_iso.json`、`p15_upload_override_tg.json`）：`dir` 仅 `common` 可用（`avatars`/`app-icons`/`.`/`..`/`../..`/`../../..` 均 500）；`folder/subdir/path/uploadDir` 无效；`filename/name/originalname/fileName/objectName/key` 均无法覆盖文件名；`../../x.txt` 被忽略重命名。
- 原计划用外部可控 HTML 回显服务（httpbin/httpbingo/postman-echo/example.com）测 `upload-remote-image`/`caiji` 的远程抓取面，因 Clash 出口对该批 TLS 目标短时 `SSL: UNEXPECTED_EOF_WHILE_READING`，未完成（phase16 已补齐 SSRF 守卫测试）。

---

## 3. 清理 / 副作用

- 本轮 `POST /api/admin/upload` 落盘文件 25 个（`/uploads/common/`），其中**两个活动文档**：
  - `/uploads/common/1797518828300-ce173aed090f402480694fc9fd453be7.xhtml`（`application/xhtml+xml`）
  - `/uploads/common/1797518831713-7dc4d57bb90343d3993b2b1037071238.shtml`（`text/html`）
  - 其余：`1797518306424-05ebef…png`、`1797518317384-c1e22d…txt`、`1797518322767-7ee7b6…`（无扩展名）、`1797518327334-de18b3…txt`、`1797518839956-5882c8…json`、`1797518843560-8d35bb…xml`、`1797518846867-9537e0…ejs`、`1797518850123-62bde7…pug`、`1797518856347-9a1384…jpg`、`1797518895060-74903a…txt`、`1797518896647-76c796…txt`、`1797518914753-babbd9…txt`、`1797518917855-c53f6a…txt`、`1797518919351-7def04…txt`、`1797518921855-5077fc…txt`、`1797518923699-7beaef…txt`、`1797518977815-5103d8…txt`、`1797519045059-2a898e…txt`、`1797519046804-65e8fb…txt`、`1797519048214-610320…txt`、`1797519049638-47e9ad…txt`、`1797519051041-acfca5…txt`、`1797519052442-c91281…txt`（上传接口无删除能力，留待运营清理）。
- `POST /api/settings` 写入的 `telegram_bot_token` / `telegram_proxy_host` / `telegram_proxy_port` 已全部恢复为空串。
- `phase15/admin_token.txt` 仅保存在本地工作区，未上传到目标；建议在修复 BBR-25 后令其自然失效（轮换密钥/递增 tokenVersion）。
- kftzc 会话/设备：通过 BBR-25 取得 token 未新增设备记录之外的可见内容（设备表新增 id=113 为代理出口，属登录验证副作用）。

---

## 4. 与 root 链路的关系

- 在 phase15 之前，接近 root 的最短链是：BBR-10 存储型 XSS → 等 `kftzc` 上线读取 token（依赖社工/运气）。**BBR-25 之后这条依赖被移除**：已直接持有管理员会话。
- 但管理员会话本身仍停在应用层：管理员写接口中目前未找到命令执行/任意写文件到非上传目录的入口（`admin/upload` 只写 `uploads/common`；`settings` 无 shell 调用；`meeting-app/generate` 返回“打包环境未就绪”）。下一步已在 phase16 继续验证（landing-file 穿越、SSRF 守卫绕过、huobi 配置 SSRF、meeting-app 时间盲注、域名绑定）。
- 结论：**BBR-25（Critical）= 管理员接管**；仍未获得服务器 shell/root。
