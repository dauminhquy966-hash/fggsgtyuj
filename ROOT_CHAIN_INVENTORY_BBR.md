# bbr 线 root 链清单（截至 2026-12-18，phase26 后）

- 目标：`yjkftzczczc.yjkft.bbroot.com`（`206.187.201.175`）
- 口径：只统计"理论终点为宿主机 root/命令执行"的链；管理员接管、存储型 XSS、license 伪造单列为"非 root 链"。
- 结论：**候选 root 链 14 条，打通 0 条。**

## 一、入口侧（外部 → 服务端执行/写文件）：8 条

| # | 链 | 当前卡点 | 还差什么 |
|---|---|---|---|
| 1 | meeting-app 打包命令拼接（`/api/meeting-app/generate`，appName/version/origin 等进构建命令） | 恒返回「打包环境未就绪」；55 组 envReady/skipEnvCheck/force/gradle/buildCmd 全入库回显但 `generate` 无感；`;sleep 6;#` 无延迟 | 服务端打包环境就绪条件（在本地环境检查，配置层绕不过）+ 构建命令拼接点（需源码/快照） |
| 2 | 上传 → 可控路径/覆盖 → 代码执行 | 所有上传路由文件名服务端随机 `<ts>-<32hex>.<ext>`；filename `../../` 被忽略；路径参数穿越 8 路由 ×7 编码全 404/业务错；nginx 静态穿越 15 条全 404/400；uploads 不被 require/模板消费 | 一个"可控文件名或路径"的原语（当前不存在） |
| 3 | SSRF（BBR-27 DNS 重绑定）→ 内网服务/元数据 → RCE | 可打 127.0.0.1 22/80/443/3000/3306，但仅 GET、不能带 `Authorization`、只回显 title/price/image/description；内部 `:3000/api/license/*` 401 需 Bearer；3306 非 HTTP；无元数据；docker0 无 Docker API、无其它容器 | 能带 Authorization/可控 body/Content-Type 的 SSRF 入口，或内网无鉴权 RCE 服务 |
| 4 | Web Push 盲 POST-SSRF（BBR-33，`push/subscribe` endpoint 未校验）→ 内网 → RCE | 服务端向任意 HTTPS 发 POST（VAPID 头 + aes128gcm 体）；`http://` 被升级/重定向到 https；无响应回读（盲）；内网无 HTTPS 目标 | 内网 HTTPS 服务 + 能读回响应的 SSRF 原语（当前均无） |
| 5 | SQLi → `INTO OUTFILE`/`ATTACH` 写文件 → 执行 | 9 个列表端点 ×7 类 payload（布尔/时间/UNION）全阴性；`admin-login-user` userId 阴性；3306 疑似 MySQL/MariaDB 但引擎未确认 | 注入点本身（不存在） |
| 6 | 命令注入参数点（export/convert/print/图片处理） | `/api/export`、`/api/convert`、`/api/print` 无路由（POST/GET 枚举 2000+ 无命中）；唯一构建/执行面是 meeting-app（同 #1）；时间盲测无延迟 | 执行类参数点（不存在） |
| 7 | 原型链污染 → RCE | phase6 阴性；phase25 `__proto__` 对 `user/renew` 无效 | 污染点（不存在） |
| 8 | settings/配置写入 → 命令或出站 → RCE | 40 键无 build/路径/命令键；telegram/huobi/OSS 写入后 16s 0 出站（phase26）；无命令注入延迟；`vapid_private_key` 泄露只能伪造推送 | 任何把配置值送进 `exec`/文件写/出站的消费点 |

## 二、主机侧（外部直接打主机）：2 条

| # | 链 | 当前卡点 | 还差什么 |
|---|---|---|---|
| 9 | OpenSSH 8.4p1 / Debian 11 / nginx 组件 CVE | SSHole CVE-2026-123158 实测 `AUTH_REJECTED`（glibc 不符）；CVE-2024-6387 不适用；Debian 11 LTS 2026-08-31 结束；内核版本未知；nginx 版本隐藏（推断 1.20.1） | 精确版本 + 可用未认证 RCE（当前没有） |
| 10 | 本机其它服务直接利用（3306 等） | 公网只开 22/80/443；3000/3306 公网 filtered；3306 仅回环（经 SSRF 观测）；无 Docker API；无其它容器 | 3306 外部不可达，且无 SQL 客户端原语 |

## 三、后渗透提权（依赖"先有执行权"）：4 条

| # | 链 | 当前卡点 | 还差什么 |
|---|---|---|---|
| 11 | Docker socket → 宿主 root | docker0 存在（172.17.0.1 网关同服务）；2375/2376 关闭；无其它容器；docker.sock 是否存在/权限未知 | 先有 node 执行权 + socket 可写 + Node 进程身份/容器边界 |
| 12 | sudo/cron/systemd 可写点 → root | 纯黑盒不可见 | 先有 shell + `sudo -l`、可写 cron/unit 枚举 |
| 13 | 内核提权（Dirty Pipe / PwnKit / overlayfs） | 内核版本未知（Debian 11 推断 5.10） | 先有 shell + `uname -r` |
| 14 | 容器逃逸 → 宿主 root | Node 是否在容器内未知（docker0 存在，但 172.17.0.1 与 127.0.0.1 服务一致） | 运行态快照（`/proc/<pid>/status`、`uid_map`、`mountinfo`、`capsh --print`） |

## 四、非 root 链（看似但终点不是 root）：3 条

| 链 | 终点 | 说明 |
|---|---|---|
| BBR-25 匿名签发 admin JWT | 管理员会话 | 会话级接管；管理员面没有"写 → 执行"闭环，差最后一跳 |
| 存储型 XSS（BBR-10 / BBR-24 / BBR-26） | 管理员浏览器会话 | 仅会话，不触达文件系统/执行；且已被 BBR-25 取代 |
| license 模块绕过（BBR-28） | 业务授权伪造 | 24 种 nginx 绕过全失败、内部 401；且不是 root |

## 五、汇总

- 14 条全部汇聚到同一个缺失环节：**一个"外部可控 → 服务端代码/命令执行"的原语**。
- 最有希望但被卡住的两条：#1 meeting-app 门禁（差服务端环境条件/源码）、#3 SSRF 入口升级（差能带 Authorization 的入口）。
- 其余 12 条已实测阴性或纯前置依赖，在当前黑盒面下没有可推进的动作。
