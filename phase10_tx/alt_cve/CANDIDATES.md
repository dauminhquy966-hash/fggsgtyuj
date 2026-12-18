# 其他可用 CVE 清点（tx 目标：txzxkf.com / 38.55.99.8，nginx 1.20.1）

> 生成：2026-12-18 01:36–01:50 CST（UTC 17:36–17:50）。本轮**对线上目标零请求**；全部复现只在 VPS `104.248.156.75` 的本地 Docker 回环靶（`nginx:1.20.1`，`127.0.0.1:19511–19514`）进行，并用 `nginx:1.31.9` 做阴性对照。
> 证据：`phase10_tx/evidence/alt_cve_local_repro_1201_20261218.txt`、`alt_cve_local_repro_20261218.json`；靶配置生成器 `phase10_tx/alt_cve/make_labs.py`。

## 1. 结论（一句话）

除已评估的 **CVE-2026-123007**（119 GiB 单连接放大 → 线上不可行）外，nginx 1.20.1 还有 **4 个带公开预认证 PoC 的堆溢出/崩溃漏洞**（CVE-2026-42945 / 9256 / 42533 / 15176），**均已在本地 `nginx:1.20.1` 用公开触发条件复现 worker 崩溃，在 `nginx:1.31.9` 上均不再触发**；四者都**依赖目标 nginx 配置命中特定指令组合**（rewrite/?+set、重叠捕获、alias+rewrite+$request_filename、regex map），当前无法从外部安全判定是否命中，且即便命中，默认路径是 **worker 崩溃（单请求 DoS）**，**RCE/root 未在 1.20.1/线上成立**（公开 RCE 依赖 ASLR 关闭或堆布局标定）。

其余组件复核结论不变：OpenSSH 7.4p1 无可用预认证服务端 RCE；PocketBase 唯一区间命中的 CVE-2026-44166 因 OAuth2 关闭不适用；kernel 仅本地提权。

## 2. 候选矩阵（按可用性排序）

| 优先级 | CVE | 问题（影响） | 影响区间 → 修 | 触发配置前提（关键） | 1.20.1 本地复现 | 1.31.9 对照 | 公开 PoC / RCE |
|---|---|---|---|---|---|---|---|
| **P1** | **CVE-2026-42945**（NGINX Rift） | `ngx_http_rewrite_module` 堆溢出；**单请求** worker 崩溃；SSRF? 否 | 0.6.27–1.30.0 → 1.31.0/1.30.1 | 命中 `rewrite` 替换串含 `?` + 紧随 `set $var $1`（未命名捕获）；URI 含大量可转义字符（`+`） | ✅ `GET /api/A*349 + '+'*969` → 200 后 worker `signal 6`（`free(): invalid next size`），master 拉起；10+100 也触发 | 200，不崩 | 官方 DepthFirst `Nginx-Rift`（`poc.py` 硬编码 ASLR-off 地址 + 固定构建）；GitHub 多个 lab RCE PoC；**线上 ASLR-on/活堆 RCE 未证明** |
| **P2** | **CVE-2026-42533** | regex `map` 捕获状态串改 → 脚本引擎堆溢出 | 0.9.6–1.31.2 → 1.31.3/1.30.4 | `map` 正则匹配，且在引用 map 输出变量前先引用其捕获变量（如 `map $http_x $g { ~^(.+)$ $1; }` + `return "$1$g";`）；触发头需 ≥16k 缓冲 | ✅ `GET /trigger/AAAAAAAA` + `X-Gadget: C*16384`（32k header buffer）→ 200 后 worker `signal 6`（`free(): invalid next size`），X-Worker-PID 31→32 | 500 + `no buffer space in script copy`，不崩 | 公开 `franklinf25/cve-2026-42533`：**stream(TLS SNI) 变体称 3/3 预认证 RCE（含 ASLR 绕过）**；HTTP 变体为确定性 crash + diagnose 安全检测器；stream 面在本目标未见使用 |
| **P2** | **CVE-2026-15176** | `alias`+`rewrite` 后读 `$request_filename` → 堆越界写 | 0.1.29–1.31.6 → 1.31.7/1.30.6 | 同一 location 同时 `alias` + 改变 URI 的 `rewrite` + `return/set/if/add_header/log_format` 读 `$request_filename`；确定性 kill 需 KB 级 prefix/alias | ✅ `GET / + 's'*3999 + /hit` → 空响应，X-Worker-PID 31→32，worker `signal 11` | 200 + ALERT `"alias" cannot be used in location ...`，不崩 | 公开 `franklinf25/cve-2026-15176`：crash PoC + 差分检测（`poc/diagnose.py` 安全）；README 明言 **RCE 未尝试**（需 ASLR off/绕过） |
| **P3** | **CVE-2026-9256** | rewrite 重叠捕获组 + 重定向/参数替换多次引用 → 堆溢出 | 0.1.17–1.31.0 → 1.31.1/1.30.2 | rewrite 正则含**重叠捕获组**（如 `^/v/((.*))$`）且替换串引用多个捕获（`$1$2`）用于 redirect/args | ✅ `GET /v/ + '+'*2000` → 空响应，worker `signal 6`；`n=900` → 302（Location 1827B，未崩溃） | 302 len 4332，不崩 | 360 研究院复现 + `w5m1n9/...9256` crash PoC；文称 heap 泄露/DoF 可辅助 ASLR，但 1.20.1 的 n=900 样本未见明显指针泄露 |
| **P3** | **CVE-2026-123633** | HTTP/2 UAF（连接池排空竞态） | 1.19.7–1.31.8 → 1.31.9/1.30.7 | h2 + `proxy_pass` 上游 + `worker_connections` 接近饱和（需洪泛压满连接槽+慢上游/RS） | 未本地复现（需连接耗尽，DoF 类） | — | `tc4dy/CVE-2026-123633-PoC-Toolkit` 等（crash oracle + 号称 ret2libc，未独立验证）；洪泛会打满连接槽，线上高风险，不建议 |
| 已排除/低价值 | CVE-2026-137663 | 丢弃请求体时子请求 UAF（重启 worker） | 0.8.21–1.31.10 | 需 SSI/mirror/auth_request/addition 子请求特性 | — | — | 无公开 PoC；常规反代/SPA 通常不启用 |
| | CVE-2026-141133 | `$document_root` 未初始化内存泄露 | 0.7.44–1.31.10 | `root/alias` 含 NUL 变量 + `$document_root` 回显 | — | — | 无公开 PoC；条件苛刻（信息泄露） |
| | CVE-2026-141128 / 118899 / 132779 | TLS1.3 keepalive 段错误 / 读请求体死循环 / early_data CPU | — | TLS1.3；纯 DoS | — | — | 无公开 PoC；不符合提权目标 |
| | CVE-2026-123634 / 125283 / 15176 之外 alias 项 | resolver UAF / alias+try_files+map 溢出 | — | resolver+动态 proxy_pass+mirror/SSI；alias+try_files+regex map | — | — | 配置前提更强、无验证过的 RCE |
| | CVE-2026-141138 / 27784 / 32647 等 mp4；dav/grpc/mail/stream/AIO/SSI/slice/charset | 条件模块 | — | 未启用推断（无证据） | — | — | 不适用或条件不足 |

（注：`CVE-2026-141132` 影响 1.23.0+，不涉及 1.20.1；`CVE-2026-42055` 需 grpc/上游 h2；`CVE-2026-141133` 为信息泄露非 RCE；`CVE-2026-121810`/HTTP3 系不适用 1.20.1。）

## 3. 对目标 `38.55.99.8` 的适用性判断（黑盒已知信息）

- 目标 nginx 1.20.1 在 443/2083/8443 启用 h2，`/api/*` 反代到 Go+PocketBase（**实测 `/api/xxx` 直达 PocketBase 响应**），静态目录 `/uploads`、`/assets`、`/landing`、`/paypage`（alias 穿越在前序 phase17 全部 400/404）。
- 对 P1/CVE-2026-42945：如果目标的 rewrite 规则是官方 PoC 形态（`rewrite ^/api/(.*)$ /internal?...; set $v $1;`），则 `/api/*` 流量不会直达 PocketBase —— 这与现有观测不符，说明该模式**大概率不成立于 `/api`**；但它可能存在于别的 location（如 SPA 路由/后台路径），未知。
- 对 CVE-2026-9256 / 42533 / 15176：分别需要"重叠捕获 + 多捕获引用"、"regex map 捕获先于输出变量引用"、"alias+rewrite+$request_filename"，均为**非典型配置**，没有外部可观测迹象。
- **不存在"安全探测"手段能远程判断这些配置是否存在**：触发请求本身就是溢出 payload；命中即会杀掉一个 worker（master 立刻拉起，单 worker 宕机对多 worker 线上通常只是瞬时连接中断，远程几乎不可观测）。因此本轮**不发任何目标请求**，等操作者决定是否做"单请求配置命中试探"（有瞬时 DoS 风险，需窗口与批准）。

## 4. 其它组件复核

- **OpenSSH 7.4p1**：2026 新 CVE-2026-35385–35388、35414 均为客户端/低危；CVE-2026-123158（SSHole）需 musl 且无 PAM（目标 CentOS7/glibc，不适用）；CVE-2024-6387 需 8.5p1+（不适用）；CVE-2023-48795 Terrapin 仅 MITM；CVE-2018-15473 本目标前测为阴性。⇒ 无可用预认证服务端 RCE。
- **PocketBase [0.27.0, 0.36.0)**：CVE-2026-44166（OAuth2 账号预劫持，修 0.22.42/0.37.4）版本区间命中但 **OAuth2 全关**（仅密码，phase9_tx 已实证）→ 不适用；CVE-2024-38351（<0.22.14，OAuth2）不适用；CVE-2026-82410（worker goroutine panic 未 recover → 进程退出，修 0.39.7）区间命中但公告无触发路径、无公开 PoC。
- **CentOS 7 / kernel 3.10**：只有本地提权 CVE，需先拿到 shell。
- **Go 应用层**：自研 Go + PocketBase 嵌入，无 CVE 级条目。

## 5. 建议的下一步（择一，需操作者定）

1. **不碰线上**：把上述 4 个 CVE 作为"如果目标配置命中则单请求 DoS"的记录项，继续仅本地/应用层方向（如应用逻辑漏洞）。
2. **批准单请求配置命中试探**（低流量，1 个请求/候选，命中则 1 个 worker 瞬间崩溃后被 master 拉起）：可先验 P1（42945，最常用 rewrite 模式）再验 P2；建议低峰期，且需接受瞬时抖动与目标 error_log 留痕风险。远程可观测性弱（多 worker 下几乎无感），属于"投一张牌看是否崩"。
3. 转 `CVE-2026-123633` 本地复现（VPS 回环、不碰线上）评估其真实可利用性；但该方向本质是连接槽耗尽，线上不可接受。

## 6. 复现命令摘要（仅 VPS 本地回环）

```bash
# 生成四套配置（已生成于 /root/phase10_tx/alt_cve）
python3 /root/phase10_tx/alt_cve/make_labs.py /root/phase10_tx/alt_cve
for t in 42945 9256 15176 42533; do
  docker rm -f alt$t; docker run -d --name alt$t --network host \
    -v /root/phase10_tx/alt_cve/lab$t/nginx.conf:/etc/nginx/nginx.conf:ro nginx:1.20.1
done
# 触发（Python）：42945=/api/A*349+'+'*969 @19511；9256=/v/'+'*2000 @19512；
# 15176=/+'s'*3999+/hit @19513；42533=/trigger/AAAAAAAA + X-Gadget:C*16384 @19514
# 固定版对照：同配置把 nginx:1.20.1 换成 nginx:1.31.9（全部不崩）
```
