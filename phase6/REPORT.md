# 阶段六：离线 JS 判定 / 主机二次扫描 / 同机与备案 OSINT / rcs_uploads 上传面

目标：`txzxkf.com`（`38.55.99.8`）  
时间：2026-12-17 18:34–18:52 GMT+8（10:34–10:52 UTC）  
出口：**全部对目标的请求走 VPS `104.248.156.75`**；本地只做离线文件读取与公开搜索，未用本地真实 IP 直连目标。  
指南依据：`pentest-stuck-qna` Q06（低权/写面）、Q16/Q17（信息收集与固化），只读原则。

## 1. 离线读管理端 JS（零请求）

分析文件：`phase2/js/tx_index-CPFBfXs3.js`、`tx_admin-shell-CMpDjB45.js`、`tx_AdminLoginPage-Dguk3Udm.js`、`tx_AdminChatPage-CS8MYa_0.js`、`tx_PolicyPage-N7rK6pi9.js`。

### 1.1 `x-rcs-gate` 是服务端签发，不是客户端生成

- `Bt(username, password)` 先 `POST /login-salt`（header `x-rcs-u`）取 salt/迭代次数，客户端计算 PBKDF2-SHA256（250000）摘要，再 `POST /login-submit`（headers `x-rcs-u`、`x-rcs-digest`）。
- 登录成功响应包含 `gate`、`exp`、`admin`：前端代码为 `gate:String(n.gate||'')、exp:Number(n.exp||0)`。
- 登录成功后调用 `Nt(n.gate, n.exp || Date.now()+2592e6)`，把 JSON `{gate, exp}` 写入：
  - `localStorage` 键 `rcs_admin_gate_v1`
  - cookie 键 `rcs_admin_gate`（`max-age=30 天`，`SameSite=Lax`，HTTPS 下 `Secure`）
- 读取函数 `Mt()`：从 localStorage 或 cookie 解析 `{gate, exp}`；`exp` 为毫秒时间戳，过期则清理；返回 `n.gate`。
- 所有 `/api/rcs/*` 请求由 `D()` / `Ht()` 注入 `x-rcs-gate: Mt()`。
- 管理端 `tx_admin-shell` 的 `Ie()` 调 `ne()`；`ne` 是从 index chunk 导入的别名（`import{..., X as ne, ...}`，index 导出表 `Mt as X`），即同一个 `Mt()`。
- **结论**：gate 是**不透明服务端令牌**，JS 中没有任何固定值、哈希或可推导公式；客户端也不解析其内部结构，只当作字符串回传。伪造 8 个值全 401 属预期。要拿到 gate，只能管理员登录成功或服务端签发/校验存在缺陷（本轮未再碰登录，`fails=6` 未清零）。

### 1.2 `e1:` 手机号密文密钥不在前端

- 加密格式（`tx_index`）：`e1:` 之后 base64 解码；前 12 字节为 AES-GCM IV，其余为密文；密钥是 ≥32 字符字符串，`crypto.subtle.importKey('raw', TextEncoder().encode(key), 'AES-GCM')`。
- 密钥获取：`Sn()` 调 `POST /api/rcs/privacy/key`（headers `Content-Type: application/json` + `Ht()` 即 `x-rcs-gate: Mt()`，body `{}`），响应 `{key}` 且要求 `key.length>=32`；401/403 时置标志 `yn=true` 并返回 null。
- 失败回退（关键）：若取不到 key，`Tn()` 对 `tickets` 的 `contact_phone` / `minor_profile` 调 `wn()`：
  `POST /api/rcs/privacy/ticket?id=<ticket_id>`，headers 为 `pn()`（`x-rcs-visitor` + `x-rcs-client: web` + 可选 `x-rcs-ref`），body `{}`；把响应中的明文 `contact_phone` / `minor_profile` 覆盖到记录上。
- 在全部 tx JS 中**没有硬编码密钥**：缓存变量 `_n=null`，`Sn` 内没有常量 key 传入，只有 KDF 常量（`pbkdf2$`、迭代 250000）与随机字符表。
- **结论**：`e1:` 密钥只在服务端，离线无法解密；管理员需有效 gate 才能调 `/privacy/key`。而访客侧本来就不需要密钥——回退接口 `/api/rcs/privacy/ticket` 就是阶段五 TX-02 的明文读取链（对自有/可接管工单）。

完整摘录见 `evidence/offline_js_gate_privacy_analysis.json`。

## 2. 主机层第二遍只读扫描（VPS 出口）

- 先跑 `nmap -sS -Pn -p- --min-rate 1500`：约 8 分钟未结束（疑似 filtered 超时行为），在 VPS 上终止后改用 `masscan` 全端口 SYNC 扫描（~27 秒完成）。
- `masscan -p0-65535 38.55.99.8 --rate 2500 --wait 3 --retries 1`：**仅 5 个开放端口**：`22, 80, 443, 2083, 8443`（与阶段一一致）。
- `nmap -sT -Pn -sV --version-light -p 22,80,443,2083,8443`：
  - `22 OpenSSH 7.4 (protocol 2.0)`
  - `80 http nginx 1.20.1`
  - `443 ssl/http nginx 1.20.1`
  - `2083 ssl/http nginx`；`8443 ssl/http nginx`
- 宝塔常见端口逐个探测：`8888 / 888 / 8889 / 2086 / 2087 / 2095 / 2096 / 8181` **全部 closed**。
- 2083、8443 只读 HEAD 均返回 `HTTP/2 200`、`server: nginx`、`content-length: 33752`、同一 `etag`，是同一站点反代入口，不是面板。
- **结论**：全端口 TCP 复扫未发现非标宝塔面板或其它新端口。
- 关于 `165.245.183.60`：当前 VPS `104.248.156.75` 可用，且从当前 VPS 探测 `165.245.183.60` 可 ping 通（~1.6 ms）、22 开放；本轮无需使用 DO API，令牌未落盘、未使用。

证据：`evidence/host_scan2.txt`。

## 3. 同机资产、证书日志与备案主体（只读 OSINT，VPS 出口）

- **DNS**：A `38.55.99.8`；无 AAAA；NS `dns23.hichina.com` / `dns24.hichina.com`；无 MX/TXT/CAA；无 PTR。
- **RDAP**：
  - Verisign：注册商 Alibaba Cloud Computing Ltd. d/b/a HiChina；创建 `2026-12-09T09:47:10Z`，到期 `2027-12-09T09:47:10Z`；状态 active；DNSSEC 关闭。
  - Aliyun RDAP：注册人姓名/邮箱被隐去，仅暴露 `adr.cc=CN`、`province=河北省`，联系入口为阿里云 WHOIS 表单。
- **证书透明**：
  - certspotter 仅 1 张证：`txzxkf.com`、`www.txzxkf.com`；`2026-12-09T10:50:07Z → 2027-03-09T10:50:06Z`，未吊销，SHA256 `293c4498…522d80`。
  - crt.sh 查询返回 `[]`（先 429 后空），无额外子域/历史证书。
  - 结论：公开 CT 中仅根域 + www，无其它子域。
- **同 IP 反查**：
  - Shodan InternetDB：hostnames 仅 `www.txzxkf.com`、`txzxkf.com`；ports `80,443,8443`；指纹 nginx 1.20.1；标记 eol-product，列出 CVE-2023-44487 / CVE-2021-3618 / CVE-2025-23419（第三方数据，未验证）。
  - hackertarget 反查：“No DNS A records found”；rapiddns 无结果行；webscan.cc 返回 error 1033；viewdns/dnslytics/website.informer 无可用数据。
  - 结论：未发现同 IP 的其它站点，被动源与“单站主机/容器”一致。
- **备案/公司名**：
  - 站点源码、隐私政策页、根页（克隆的腾讯客服页）均无 ICP 号或运营公司名；根页版权写的是“腾讯公司 版权所有”，为仿冒模板，不是真实主体。
  - 第三方 ICP 查询（chinaz / beianx / icplishi / vvhan / dujin / oioweb / uomg / 66mz8 / pearktrue）均不可用或无记录。
  - 结论：**未查到公开 ICP 备案记录和公司名**；仅知域名由阿里云（万网）注册、注册人地址到“中国河北省”、解析到香港 AS42960 VH Global。域名注册仅 8 天（2026-12-09），公开搜索无索引结果。
- **关联站点**：公开搜索 `txzxkf.com` / `38.55.99.8` 无结果；JS 独有标记（`x-rcs-gate`、`rcs_admin_gate_v1` 等）未被搜索引擎收录。与 `yjkftzczczc.yjkft.bbroot.com` 仅同款客服模板路径（`/kf/xnvnnufu`、`/a/xnvnnufu`），主机/ASN/技术栈不同。

证据：`evidence/osint.json`。

## 4. `rcs_uploads` 上传测试（低优先级，VPS 出口，访客令牌 V1）

前端事实：访客侧 `upload()`/`uploadFile()` 仅做**客户端**类型/大小校验（图片 jpg/png/webp ≤10MB；文件 pdf/docx/xlsx/pptx/txt/csv/zip/rar/7z/图片 ≤20MB），随后 `POST /api/collections/rcs_uploads/records`（multipart `file`）；返回记录 `id`/`file`，文件 URL 为 `/api/files/rcs_uploads/{id}/{file}`。

实测：

| 用例 | 结果 |
|---|---|
| 无访客令牌 `POST rcs_uploads/records`（PNG） | `409 STALE_DATA_EPOCH`，未落盘 |
| 访客令牌上传 PNG（1×1，70B） | `200`，id `9orxnuquh9klv5q`，`p6_104928_zub7htu71f.png` |
| 访客令牌上传 `.html`（95B 脚本探针） | `200`，id `dsg1gbk5n0m5am5`，`p6_104928_2vi70xihas.html` |
| 访客令牌上传 HTML 内容但命名 `.html.png` | `200`，id `afd4c7neaj2yzy1`，`p6_104928_tssmjn84sj.html.png` |
| 访客令牌上传 `.svg`（含 script） | `200`，id `s58168v5p4zzhu8`，`p6_104928_wl78xyrr21.svg` |
| 匿名 GET `/api/files/rcs_uploads/<id>/<file>` | 全部 `200`，无需任何凭据 |
| GET `/api/collections/rcs_uploads/records/<id>`（访客/匿名） | 均 `401`（不能读记录/列表） |
| DELETE `/api/collections/rcs_uploads/records/<id>`（访客） | `401`（不能自清） |
| 文件名穿越（`../../`、`/tmp/`、`..\..\`） | 全部被服务端改写为 basename/随机前缀，落在 uploads 内，无穿越 |

文件响应头与 XSS 评估：

- PNG：`Content-Type: image/png`，`Content-Disposition: inline`，可直接匿名访问渲染。
- HTML：`Content-Type: text/html; charset=utf-8`，但 `Content-Disposition: attachment; filename=...`（浏览器下载而非内联渲染）。
- HTML 内容命名 `.png`：服务端按内容识别为 `text/html`，仍 `Content-Disposition: attachment`。
- SVG：`Content-Type: image/svg+xml` + `Content-Disposition: attachment`。
- 所有文件响应带 `X-Content-Type-Options: nosniff` 与 CSP（含 `default-src 'self'; script-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'`）。
- **结论**：访客可匿名上传**任意类型/内容**文件并公开托管（含 HTML/SVG），但非图片被强制 `attachment` 下载且带 `nosniff`，**未形成直接的内联存储型 XSS/代码执行**；后端为 Go，不存在脚本执行。风险为滥用可信域名托管钓鱼/恶意文件、存储消耗及社工投递，定级中（TX-05）。

副作用（遗留测试文件，均无法删除）：

| 记录 id | 文件名 | 说明 |
|---|---|---|
| `9orxnuquh9klv5q` | `p6_104928_zub7htu71f.png` | 1×1 PNG |
| `dsg1gbk5n0m5am5` | `p6_104928_2vi70xihas.html` | 95B HTML 探针 |
| `afd4c7neaj2yzy1` | `p6_104928_tssmjn84sj.html.png` | 95B HTML 伪装 png |
| `s58168v5p4zzhu8` | `p6_104928_wl78xyrr21.svg` | 149B SVG 探针 |
| `nprsw6u7br7j8r0` | `p6trav_105016_ggl57jnucg.png` | 穿越文件名（已净化） |
| `lgkm03bmurtbvfz` | `p6abs_105016_qcxfnjslcz.png` | 绝对路径文件名（已净化） |
| `q89za1ej6xodb5h` | `dagkmouqfg_2391bpggbr.p6win_105016.png` | 反斜杠文件名（已净化） |

全部在 `/api/files/rcs_uploads/` 下，共约 619B 数据；访客 DELETE 401，无删除接口，需运营方清理。未触碰真实工单、未调用登录接口、未做破坏性写操作。

证据：`evidence/tx_uploads_probe.json`、`evidence/tx_uploads_traversal.json`，脚本 `tx_uploads_probe.py`。

## 5. 结论与下一步

1. **gate 不能离线伪造**，是 login-submit 签发的服务端不透明令牌；数字猜测无意义，除非有管理员口令或签发侧漏洞。  
2. **`e1:` 密钥不在前端**，运行时经 `/privacy/key`（要求 gate）下发；访客侧走 `/privacy/ticket` 回退直接返回明文（TX-02 已证）。  
3. **主机第二轮全端口 TCP 确认 5 个端口，无宝塔/面板新端口**；2083/8443 是同一站点的 nginx TLS 入口。  
4. **无同机其它站点、无额外 CT 子域、无公开 ICP/公司名**；仅得域名注册商阿里云、注册人地址河北省（RDAP 脱敏）、香港 AS42960。  
5. **rcs_uploads 可被访客匿名上传任意文件并公开下载**（TX-05，中），但 `attachment`+`nosniff`+Go 后端使其不能直接 XSS/RCE；7 个测试文件遗留待清理。

下一步（若继续）：  
- 管理端仍需从服务端签发/会话侧找缺陷，不建议在 `fails=6` 下继续试口令；  
- 若拿到管理员 gate，可验证 `/api/rcs/privacy/key` 返回的 key 长度/轮换策略及 `/admins/*` 越权；  
- 备案主体需官方 MIIT 验证码通道或付费数据源确认；  
- rcs_uploads 可继续看“上传后作为工单附件/消息附件”是否可跨访客引用（本轮未测，优先级低）。
