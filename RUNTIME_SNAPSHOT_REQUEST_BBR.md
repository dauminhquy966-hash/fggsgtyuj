# 只读运行态快照采集请求 — bbr 线目标主机

- 日期：2026-12-19（phase39a）
- 对象：`yjkftzczczc.yjkft.bbroot.com`（`206.187.201.175`）
- 采集脚本：`collect_bbr_runtime_snapshot.sh`（本目录，109 行，**只读**）
- 目的：用一次只读采集，把当前「全部 UNKNOWN」的运行态事实变成可判定输入，决定 Node2Shell 链（应用进程代码执行）与内核提权分支（Dirty Wrap / SCTPhantom）是否成立。

## 怎么跑

在目标主机上以 root 执行（只为能读 `/proc/<pid>/status` 等字段）：

```bash
sudo bash collect_bbr_runtime_snapshot.sh > bbr_runtime_snapshot_$(date +%Y%m%d_%H%M%S).txt 2>&1
```

把生成的 txt 原样回传即可。脚本不会修改系统、不安装软件、不重启服务、不访问网络。

## 采集什么（A–E 五段）

| 段 | 内容 | 决定的结论 |
|---|---|---|
| A 主机/内核 | `uname -a`、`/etc/os-release`、`/proc/version`、`/proc/cmdline`、`linux-image*` 包版本、`changelog.Debian.gz` 中 CVE-2026-145930 / CVE-2026-64564 关键字、`/boot/config-$(uname -r)` 的 `CONFIG_TLS`/`CONFIG_IP_SCTP`、`lsmod`、`modinfo tls sctp`、modprobe blacklist、userns sysctl、AppArmor | 内核分支：Dirty Wrap 仅 bullseye 5.10 ≤5.10.275-1 未修（需 tls）；SCTPhantom 仅内核包 <5.10.272-1 适用；linux-6.1 ≥6.1.195-1~deb11u1 两条都排除 |
| B 进程定位 | 监听 `127.0.0.1:3000` 的 pid（回退 `pgrep node`）、`/proc/<pid>/status` 选定字段（Uid/Gid/CapEff/CapBnd/Seccomp/NoNewPrivs）、`cgroup`、`uid_map`、namespace 链接、`mountinfo` overlay/docker 行、**环境变量白名单**（`UV_THREADPOOL_SIZE|NODE_ENV|NODE_OPTIONS|PORT|HOST`）、fd 数量、systemd unit 的 `User/ExecStart/Restart/Environment` | 进程身份与边界：宿主 root / 宿主普通用户 / 容器内 root；崩溃后是否自动重启；线程池大小 |
| C Node 运行时 | `node -v`；`process.versions`（node/brotli/zlib/v8）；`BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH`（ABSENT 或 -17）；`readelf -h` 的 `Type`（ET_EXEC/ET_DYN）；`readelf -d` 的 NEEDED（是否系统 libbrotli）；`ldd`；`dpkg -S`（是否 apt 包）；二进制 sha256；`FORMAT_BLOCK_SWITCH` 字符串计数 | 代码执行前提：是否官方 20.19.5–20.20.2 构建、是否非 PIE、是否静态内嵌 brotli、补丁状态 |
| D 容器边界 | `docker ps -a`、`/var/run/docker.sock`、按 cgroup 容器 ID 的 `docker inspect`（User/Privileged/CapAdd/Binds/RestartPolicy/NetworkMode/PidMode）、进程树 | 容器内 UID 0 ≠ 宿主 root；是否 privileged / 挂 docker.sock |
| E 可选 | 应用目录附近 `package.json` / lockfile 的路径与 `node-fetch` 版本行（**只 grep 版本行，不导出源码**） | 客户端库版本是否 2.6.7 |

## 不采集什么

- 不读取、不导出任何用户数据、聊天内容、手机号、订单、数据库内容。
- 不导出完整环境变量（仅白名单 5 个键）。
- 不导出 token/密钥/证书私钥；不导出应用源码（E 段仅版本行，可拒绝提供）。
- 脚本无写操作、无网络请求、无安装、无重启。

## 回传后怎么用（判定映射）

| 快照读数 | 结论 |
|---|---|
| `process.versions.node` ∈ 20.19.5–20.20.2 且 `block_switch=ABSENT` 且 `ET_EXEC` | 版本 + 路径 + 构建三项坐实（与 phase37a/38a 本地结果对齐） |
| `block_switch=-17` 或 node ≥ 22.23.4/24.22.1/26.12.1 | 已修，Node2Shell 链关闭 |
| 进程 `Uid=0` 且非容器 | RCE = 宿主 root（链一步到位） |
| 进程非 root 且非容器 | RCE = 该用户；内核分支按 A 段判定（Dirty Wrap 条件候选 / SCTPhantom 视包版本） |
| 容器内（cgroup/uid_map 非空） | RCE = 容器身份；需逃逸或内核 LPE；看 D 段 privileged/docker.sock |
| `Restart=always`/`on-failure` 或容器 restart policy | 崩溃后能否重试的决定因素 |
| `uname -r` + 内核包版本 | 直接套 phase36b 判定树 |

## 与现有文档的关系

- 命令来源合并自：`phase34b/REPORT.md` §5、`phase36b/REPORT.md` §3.3、`phase32a/runtime_requirements.md` A–E、`phase33a/REPORT.md` §3。
- 本请求不改变红线：拿到快照前不对目标发任何触发流；快照只用于判定，不写入公开仓库以外的位置（回传文件存工作区，报告只摘录字段）。
