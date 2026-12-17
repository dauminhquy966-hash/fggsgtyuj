# Phase 20（bbr）· meeting-app 打包门禁字段模糊测试 + DNS 重绑定私网横向（docker0 段）

- 日期：2026-12-18 01:10 – 01:45（UTC+8）
- 目标：`https://yjkftzczczc.yjkft.bbroot.com`（`206.187.201.175`）
- 出口：Clash `http://127.0.0.1:7897`（`168.144.131.3`），未直连目标
- 凭证：`kftzc` 管理员 token（`phase15/admin_token.txt`）
- 结论：**未新增 root 链**。两项阴性：① `meeting-app` 配置可存任意 JSON 字段（BBR-31，信息/低），但 `generate` 对 55 个候选"环境就绪"字段全无感，门禁 `打包环境未就绪` 无法绕过；② 经 BBR-27 重绑定把 SSRF 横向打到 `172.17.0.1`（**目标主机存在 docker0**），仅命中与 `127.0.0.1` 相同的 nginx/node（0.0.0.0 绑定），无 Docker API（2375/2376 关闭）、docker0 上无其它存活容器（`.2–.6` 全 `EHOSTUNREACH`）、`172.18.0.1` / `10.0.0.1` / `192.168.1.1` 不可达。

## 1. BBR-31（信息/低）`POST /api/meeting-app/config` 任意字段存储（mass assignment）

- 位置：`POST /api/meeting-app/config`（`Content-Type: application/json`，需登录 token；管理员/低权均可，configured meetingId 需存在）。
- 行为：除 `meetingId` 外的任意 key 都被原样写入该记录的 `config` JSON（**整体替换**，POST 的 body 即新 config）并回显。
- 实测 55 组候选（`evidence/p20a_envbypass_fuzz.json`，脚本 `p20a_envbypass_fuzz.py`）：
  - 开关类：`envReady/buildReady/ready/force/forceBuild/skipEnvCheck/skipCheck/skipEnv/noCheck/docker/localBuild/useLocal/debug`
  - 路径/工具类：`buildEnv/gradle/gradleHome/javaHome/java_home/sdkPath/androidSdk/androidHome/ANDROID_HOME/toolPath/buildTool/buildToolPath/templatePath/workDir/outputDir/apkPath/scriptPath/nodePath/pythonPath`
  - 命令/构建类：`buildCmd/buildCommand/cmd/command/script/packager/dockerImage/engine/builder/buildServer/builderUrl/buildUrl/mode/platform/target/remote/apkUrl/apkName/packageName/applicationId`
- `POST /api/meeting-app/generate` 对以上任何字段都无感，恒返回 `{"code":1,"msg":"打包环境未就绪，配置已保存"}`、`status=failed`。说明门禁检查的是**服务端本地环境（可执行/目录存在性）**，不读取配置。
- 影响：存储型冗余字段 / 配置污染（可存任意大小 JSON，占库）；**无注入、无路径控制、无 RCE**。
- 清理：已 `POST /api/meeting-app/config {"meetingId":"zzbuwi95jrvf"}` 将 `config` 重置为 `{"meetingId":"zzbuwi95jrvf"}`（`updatedAt` 更新为 01:25:09）。
- 修复：config 按白名单字段入库；`generate` 的环境检查与配置解耦并记录来源。

## 2. BBR-27 扩展：DNS 重绑定横向探测（docker0 / 私网网关）

**方法**：复用 rbndr.us TTL=0 轮换域 `<hex_internal_ip>.68f89c4b.rbndr.us`（目标内网 IP ⇄ 自有 VPS `104.248.156.75`；VPS `:80` 临时 418 探针 + 临时 `ufw allow 80/tcp`），经 `POST /api/caiji/xianyu {url: http://host:port/}`。校验阶段解析到公网通过 → `fetch` 再解析落到内网 IP。

**判据**：`不允许访问内网地址`＝校验命中私网（blocked）；`network timeout`＝校验公网、fetch 落到不可达公网（VPS）；`ECONNREFUSED <ip>:<port>`＝内网 IP 可达但端口关闭；`EHOSTUNREACH <ip>`＝内网 IP 无主机；HTTP 状态码/`采集成功`＝内网 HTTP 服务；`Parse Error`＝内网非 HTTP 服务。

**结果**（`evidence/p20b_lateral_rebind.json`、`p20c_docker_siblings.json`、`p20d_lan_gateways.json`）：

| 目标 IP | 端口 | 结果 | 判定 |
|---|---|---|---|
| 172.17.0.1 (docker0) | 80 | HTTP 404 | 存在：nginx 监听 0.0.0.0:80（同 127.0.0.1） |
| 172.17.0.1 | 443 | HTTP 400 | 存在：nginx TLS（同 127.0.0.1） |
| 172.17.0.1 | 3000 | HTTP 200 采集成功 | 存在：Node 应用监听 0.0.0.0:3000（SPA 官方客服） |
| 172.17.0.1 | 2375 / 2376 / 3306 / 8080 / 9000 | ECONNREFUSED | 无 Docker API、MySQL 仅 127.0.0.1、无其它服务 |
| 172.17.0.2 – .6 | 80/3000/3306/6379/8080/9000 | 全部 `EHOSTUNREACH` | **docker0 上无其它存活容器** |
| 172.18.0.1 | 2375/2376/3000/3306/80/8080/9000 | 全 timeout | 该接口不存在（非本机地址） |
| 10.0.0.1、192.168.1.1 | 80 / 3000 | 仅 timeout | 不可达 / 非本机地址 |
| 172.17.0.7 | 3000 | 仅 blocked_precheck（扫描提前结束） | 未定论（按 .2–.6 趋势无主机） |

**说明与局限**：
- 目标→VPS 方向公网腿多为 15–17s timeout（VPS 虽有 418 探针且 ufw 放行，但目标侧到该 IP 不可达），每次探测成功命中内网的概率约 1/12（校验公网 × fetch 私网），故单端口需 6–9 次尝试；172.18/10/192 等「无接口」目标全是 timeout，耗时过大，`p20b` 全量扫描在 172.18.0.1 处中止，`10.0.0.1`/`192.168.1.1` 由 `p20d` 补测，`172.17.0.7` 未测完。
- 结论：**存在 Docker（docker0 172.17.0.1），但无暴露的 Docker API、无其它容器**；`172.17.0.1` 上可用的仍是与 `127.0.0.1` 相同的 nginx/node 端口，**无新增攻击面**。

## 3. 清理 / 残留

- `meeting-app` 记录 `zzbuwi95jrvf` 的 `config` 已重置为 `{"meetingId":"zzbuwi95jrvf"}`（`updatedAt` 更新 1 次）；记录本身仍为无删除接口的残留。
- 自有 VPS `104.248.156.75`：`systemctl stop q7k2probe` + `reset-failed`、删除 `/tmp/q7k2srv`、`ufw delete allow 80/tcp`；复核 `ufw status | grep -c 80/tcp = 0`、`:80` 无监听。
- phase20 未新增上传、订单、settings 改动。

## 4. 对 root 链的意义

- 应用层：`meeting-app` 的「打包环境未就绪」是硬门禁，配置字段无法影响；除非服务端安装构建环境，否则该功能始终不可达。
- 网络层：目标主机有 Docker 但处于闲置状态（无容器、无 API 暴露）；docker0 对 SSRF 的暴露与回环一致，无横向跳板。
- **仍未获 shell/root**；剩余方向与此前一致：能带 `Authorization`/POST body 的 SSRF 入口、主机层 OpenSSH 8.4p1 / Debian 11 CVE（glibc 不匹配）、或等待新组件版本 CVE。

## 5. 产物

- `phase20/p20a_envbypass_fuzz.py`、`phase20/p20b_lateral_rebind.py`、`phase20/p20c_docker_siblings.py`
- `phase20/evidence/p20a_envbypass_fuzz.json`、`p20b_lateral_rebind.json`、`p20c_docker_siblings.json`、`p20d_lan_gateways.json`
- `phase20/lateral.log`、`phase20/docker_siblings.log`
- `phase20/REPORT_p20.md`、`phase20/findings_p20.json`
