#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append PH10-RIFT-RPM-01 (PoolSlip x Rift on nginx.org EL7 RPM build) to REPORT/README/HANDOVER/memory/findings."""
import io
import json
import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))          # phase10_tx
RECON = os.path.dirname(ROOT)
WS = os.path.dirname(RECON)
REPORT = os.path.join(ROOT, "REPORT.md")
FINDINGS = os.path.join(ROOT, "findings_phase10.json")
README = os.path.join(RECON, "README.md")
HANDOVER = os.path.join(RECON, "HANDOVER.md")
MEMORY = os.path.join(WS, ".workbuddy", "memory", "2026-12-17.md")


def read(p):
    with io.open(p, "r", encoding="utf-8") as f:
        return f.read()


def write(p, s):
    with io.open(p, "w", encoding="utf-8", newline="\n") as f:
        f.write(s)


def must(cond, msg):
    if not cond:
        print("FAIL:", msg)
        sys.exit(1)


# ---------- REPORT.md ----------
r = read(REPORT)
sec = """## 3.18 阶段 I 移植（PH10-RIFT-RPM-01）：nginx.org EL7 RPM 构建（nginx-1.20.1-1.el7.ngx）上 PoolSlip×Rift worker 级 `system()` 复现（2026-12-18 02:50–02:53 UTC，目标零请求）

§3.15 的阶段 I 证明基于源码编译的 nginx 1.20.1（`c7nginx`，glibc 2.17-326）。为覆盖「目标若是 nginx.org EL7 官方包构建」这一情形，新建本地容器 `c7rpm`（`centos:7` + `nginx-1.20.1-1.el7.ngx.x86_64.rpm`，gcc 4.8.5 构建，glibc 2.17-317.el7，openssl-libs 1.0.2k；`rpm -ivh --nodeps` 安装，缺 `openssl` 元包但 `libssl/libcrypto.so.10` 已由 openssl-libs 提供），沿用同一靶配置 `/lab/nginx_src.conf`（`/api/v1/(.*)` rewrite+set、`/api/upload`、`/search` PoolSlip 回显、`/healthz`），`--network host` 监听 19323，worker `uid=999(nginx) gid=998(nginx)`。脚本 `scripts/scenario_v5r.py`（= `scenario_v5.py` 容器名替换为 c7rpm）、`scripts/run_v5r.sh`、`scripts/c7rpm_setup.sh`；证据 `c7lab/evidence/v5r_calib.log`、`v5r_run1.log`、`v5r_run2.log`、`v5r_rce_proof.txt`。

- **标定（SNAP=1，静态 target=0x5959）**：`S=0xfc040 H0=0xfc030`，`cmd holder off=0x27680`，`T=field-S=0x2070`，`v pool chunk=0xfe060`、`cleanup field off=0xfe0b0`；同一 64KB 块内 tiled 候选 52 个。
- **常量对照**：

| 项 | 源码编译 `c7nginx`（glibc 2.17-326） | nginx.org EL7 RPM `c7rpm`（glibc 2.17-317） |
|---|---|---|
| `N_PAD` / `K_ESC` / `TARGET_OFF`（field-S） | 5088 / 1072 / 0x2070 | 5088 / 1072 / 0x2070 |
| `HOLE` / `V_OFF` | 0x1820 / 0x810 | 0x1820 / 0x810 |
| `H0_OFF`（S-0x10，相对 heap_lo） | 0xfc0e0 | **0xfc030**（`run_v5r.sh` 在 `cd /lab` 下启动；早期手动从 `/` 启动时为 **0xfc020**） |
| `CMD_HOLDER_OFF` | 0x27730 | **0x27680**（对应 H0=0xfc030；H0=0xfc020 时为 0x27670） |
| `libc_base - leak[1729]` | -0x17482e0 | -0x17492e0 |
| `leak[1489] - heap_lo` | 0x276c8 | 0x27618（H0=0xfc030 启动环境；0xfc020 时为 0x27608） |
| `system` 偏移 | 0x432c0 | 0x432c0（libc-2.17-317 与 326 相同） |

- **实弹跑（CLOSE_V=1，`RUNS_FILE` 用标定产生的 `heapdump_v5r.bin.runs.json`，运行时按 64KB 块内 tiled 记录选 `yyyy`）**：
  - run1：`heap=0x56d3cca77000-0x56d3ccb08000`、`libc=0x759420f31000`，`yyyy=0x7128 target=2871`，`cleanup field 0xfe0b0 value 0x56d3ccb77128` → `PROOF: -rw-r--r-- 1 nginx nginx 48 ... /tmp/rce_proof`，内容 `uid=999(nginx) gid=998(nginx) groups=998(nginx)`。
  - run2：`heap=0x5605c1a3f000-0x5605c1ad0000`、`libc=0x7a750dfd9000`，`yyyy=0x6078 target=7860` → 同样 `PROOF` 成功（2/2）。
  - 另：更早一次实弹跑在 H0=0x27670/H0=0xfc020 启动环境下也成功（`yyyy=0x7068`），即 RPM 构建累计 3/3 成功。
- **偏移漂移坑**：同一二进制在不同启动环境（工作目录 `/` vs `/lab`）下 `H0_OFF`/`CMD_HOLDER_OFF`/`hr-heap_lo` 会差 0x10（0xfc020/0x27670/0x27608 ↔ 0xfc030/0x27680/0x27618）；`run_v5r.sh` 固定 `cd /lab` 后连续 5 次标定稳定为 0xfc030/0x27680。**每换启动方式必须重新标定 H0_OFF 与 CMD_HOLDER_OFF，不可跨环境复用。**
- **判定**：PoolSlip×Rift 链对 nginx 1.20.1 的 nginx.org EL7 RPM 构建同样成立（结构布局不变，仅堆起始相对常量与 libc 泄漏 delta 随构建/启动环境小幅偏移）；阶段 I 本地能力证明现覆盖源码构建与 EL7 RPM 构建两种形态。线上目标配置仍无触发形态（§3.13：`/api/*` 直达 PocketBase、无 rewrite/重叠捕获/alias/map），**不能直接移植到 `txzxkf.com`**；本轮目标零请求。

"""
if "PH10-RIFT-RPM-01" not in r:
    anchor = "\n## 4. 产物清单"
    must(anchor in r, "REPORT anchor 4")
    r = r.replace(anchor, "\n" + sec + anchor, 1)
    bullet = ("- `phase10_tx/c7lab/scripts/scenario_v5r.py`、`run_v5r.sh`、`c7rpm_setup.sh`、`phase10_tx/c7lab/evidence/v5r_calib.log`、`v5r_run1.log`、`v5r_run2.log`、`v5r_rce_proof.txt`、`heapdump_v5r.bin.runs.json`/`.json`："
              "阶段 I 移植——nginx.org EL7 RPM 构建（nginx-1.20.1-1.el7.ngx，glibc 2.17-317）上 PoolSlip×Rift worker 级 `system()` 复现（H0_OFF=0xfc030、CMD_HOLDER_OFF=0x27680 标定；2/2 成功；2026-12-18，目标零请求）。\n")
    must("\n## 5. 下一步" in r, "REPORT anchor 5")
    r = r.replace("\n## 5. 下一步", bullet + "\n## 5. 下一步", 1)
    write(REPORT, r)
print("REPORT updated:", "PH10-RIFT-RPM-01" in read(REPORT))

# ---------- findings ----------
data = json.loads(read(FINDINGS))
if "PH10-RIFT-RPM-01" not in [f.get("id") for f in data["findings"]]:
    data["findings"].append({
        "id": "PH10-RIFT-RPM-01",
        "title": "Stage I port to nginx.org EL7 RPM build (nginx-1.20.1-1.el7.ngx, centos:7 glibc 2.17-317): PoolSlip x Rift worker-level system() reproduced in c7rpm with calibrated H0_OFF=0xfc030/CMD_HOLDER_OFF=0x27680 (2/2 real runs + 1 earlier run = 3/3), proof /tmp/rce_proof uid=999(nginx); target config still does not match (zero target requests)",
        "ts_utc": "2026-12-18T02:50Z/02:53Z",
        "target_requests": 0,
        "writes": "none on target; local container c7rpm on VPS 104.248.156.75 only",
        "lab": {
            "container": "c7rpm (centos:7 + nginx-1.20.1-1.el7.ngx.x86_64.rpm, gcc 4.8.5, glibc 2.17-317.el7, openssl-libs 1.0.2k, worker uid=999(nginx) gid=998(nginx))",
            "config": "/lab/nginx_src.conf (same trigger shape as c7nginx source-build lab), listen 19323 --network host",
            "scripts": ["phase10_tx/c7lab/scripts/scenario_v5r.py", "run_v5r.sh", "c7rpm_setup.sh"]
        },
        "calibration": {"S": "0xfc040", "H0": "0xfc030", "cmd_holder_off": "0x27680", "T_field_minus_S": "0x2070", "v_pool_chunk": "0xfe060", "cleanup_field_off": "0xfe0b0", "candidates_in_block": 52},
        "constants_vs_source_build": {"N_PAD": 5088, "K_ESC": 1072, "TARGET_OFF": "0x2070", "HOLE": "0x1820", "V_OFF": "0x810", "H0_OFF_rpm": "0xfc030", "H0_OFF_src": "0xfc0e0", "CMD_HOLDER_OFF_rpm": "0x27680", "CMD_HOLDER_OFF_src": "0x27730", "libc_leak_delta_rpm": "-0x17492e0", "libc_leak_delta_src": "-0x17482e0", "heap_leak_delta_rpm": "0x27618", "heap_leak_delta_src": "0x276c8", "system_off": "0x432c0"},
        "offset_drift_note": "H0_OFF/CMD_HOLDER_OFF/hr-heap_lo shift by 0x10 between start environments (manual start from / -> 0xfc020/0x27670/0x27608; run_v5r.sh with cd /lab -> 0xfc030/0x27680/0x27618, stable over 5 calibrations); recalibrate per start environment",
        "real_runs": [
            {"run": 1, "heap": "0x56d3cca77000-0x56d3ccb08000", "libc": "0x759420f31000", "yyyy": "0x7128", "target": "2871", "proof": "/tmp/rce_proof uid=999(nginx) gid=998(nginx) groups=998(nginx)"},
            {"run": 2, "heap": "0x5605c1a3f000-0x5605c1ad0000", "libc": "0x7a750dfd9000", "yyyy": "0x6078", "target": "7860", "proof": "/tmp/rce_proof uid=999(nginx) gid=998(nginx) groups=998(nginx)"}
        ],
        "conclusion": "stage I works on both source-built and nginx.org EL7 RPM builds of nginx 1.20.1; target config lacks trigger shape (REPORT 3.13) so not directly applicable; local proof only",
        "evidence": ["phase10_tx/c7lab/evidence/v5r_calib.log", "phase10_tx/c7lab/evidence/v5r_run1.log", "phase10_tx/c7lab/evidence/v5r_run2.log", "phase10_tx/c7lab/evidence/v5r_rce_proof.txt", "phase10_tx/c7lab/evidence/heapdump_v5r.bin.runs.json", "phase10_tx/c7lab/evidence/heapdump_v5r.bin.json"]
    })
    write(FINDINGS, json.dumps(data, ensure_ascii=False, indent=2))
print("findings count:", len(json.loads(read(FINDINGS))["findings"]))

# ---------- README.md ----------
rd = read(README)
if "PH10-RIFT-RPM-01" not in rd:
    anchor = "\n## 21. 阶段十四（bbr 专线）"
    must(anchor in rd, "README anchor")
    rb = ("- **PH10-RIFT-RPM-01（阶段 I 移植：nginx.org EL7 RPM 构建上 PoolSlip×Rift worker 级 `system()` 复现，2026-12-18 02:50–02:53 UTC，目标零请求）**：新建 `c7rpm`（`centos:7` + `nginx-1.20.1-1.el7.ngx.x86_64.rpm`，glibc 2.17-317，worker uid=999），同一 `/lab/nginx_src.conf` 配置；"
          "标定 `S=0xfc040 H0=0xfc030`、`cmd holder 0x27680`、`T=0x2070`；常量对照源码构建：`H0_OFF 0xfc0e0→0xfc030`、`CMD_HOLDER_OFF 0x27730→0x27680`、`libc leak delta -0x17482e0→-0x17492e0`、`heap leak delta 0x276c8→0x27618`，`N_PAD/K_ESC/TARGET_OFF/HOLE/V_OFF/system(0x432c0)` 不变；"
          "实弹 2/2 成功（run1 yyyy=0x7128、run2 yyyy=0x6078，`/tmp/rce_proof` = `uid=999(nginx) gid=998(nginx)`；另早期 1 次成功，共 3/3）；坑：启动环境不同（`/` vs `/lab`）H0/CMD 偏移差 0x10，须按启动方式重新标定。目标配置仍不命中（§3.13），仅本地能力证明。\n")
    rd = rd.replace(anchor, rb + anchor, 1)
    write(README, rd)
print("README updated:", "PH10-RIFT-RPM-01" in read(README))

# ---------- HANDOVER.md ----------
hd = read(HANDOVER)
if "PH10-RIFT-RPM-01" not in hd:
    anchor_row = "| PH10-STAGE2-03 | 阴性（本地评估） |"
    must(anchor_row in hd, "HANDOVER row anchor")
    idx = hd.find(anchor_row)
    end = hd.find("\n", idx)
    row = ("\n| PH10-RIFT-RPM-01 | 能力证明（本地） | 阶段 I 移植到 nginx.org EL7 RPM 构建（`c7rpm` = centos:7 + `nginx-1.20.1-1.el7.ngx`，glibc 2.17-317）：PoolSlip×Rift 标定 `H0_OFF=0xfc030`、`CMD_HOLDER_OFF=0x27680`（`S=0xfc040`、`T=0x2070`），实弹 2/2 成功（另 1 次早期成功，共 3/3），`/tmp/rce_proof` = `uid=999(nginx)`；"
           "启动环境不同（`/` vs `/lab`）H0/CMD 偏移差 0x10 须重标定 | 本地证明，目标零请求；目标配置不命中（§3.13）；`phase10_tx/REPORT.md §3.18`、`c7lab/evidence/v5r_*` |")
    hd = hd[:end] + row + hd[end:]
    old8 = "| tx worker→root 本地审计（阶段 II-B） |"
    must(old8 in hd, "HANDOVER sec8 anchor")
    i8 = hd.find(old8)
    e8 = hd.find("\n", i8)
    row8 = "\n| tx 阶段 I 移植（EL7 RPM 构建） | **已完成（本地）**：`c7rpm`（nginx-1.20.1-1.el7.ngx，glibc 2.17-317）上 PoolSlip×Rift worker 级 `system()` 2/2 成功（`H0_OFF=0xfc030`、`CMD_HOLDER_OFF=0x27680`，PH10-RIFT-RPM-01，REPORT §3.18）；目标零请求 | 线上配置不命中（§3.13），无线上动作；仅操作者批准窗口内讨论 |"
    hd = hd[:e8] + row8 + hd[e8:]
    write(HANDOVER, hd)
print("HANDOVER updated:", "PH10-RIFT-RPM-01" in read(HANDOVER))

# ---------- memory ----------
m = read(MEMORY)
if "PH10-RIFT-RPM-01" not in m:
    entry = ("\n## 2026-12-18 10:50–10:54 CST 阶段 I 移植：nginx.org EL7 RPM 构建上 PoolSlip×Rift worker 级 system()（PH10-RIFT-RPM-01，目标零请求）\n"
             "- 新建容器 `c7rpm`（centos:7 + nginx-1.20.1-1.el7.ngx.x86_64.rpm，gcc 4.8.5，glibc 2.17-317.el7，openssl-libs 1.0.2k，rpm -ivh --nodeps 缺 openssl 元包但 libssl/libcrypto.so.10 已有；worker uid=999 nginx）。\n"
             "- 配置沿用 /lab/nginx_src.conf（--network host，19323）；脚本 scenario_v5r.py（sed c7nginx→c7rpm）、run_v5r.sh（每次重启 nginx 且 cd /lab）、c7rpm_setup.sh。\n"
             "- 标定（run_v5r.sh 启动环境）：S=0xfc040 H0=0xfc030，cmd holder 0x27680，T=field-S=0x2070，v pool chunk 0xfe060，cleanup field 0xfe0b0，块内 tiled 候选 52。\n"
             "- 对照源码构建 c7nginx：N_PAD 5088、K_ESC 1072、TARGET_OFF 0x2070、HOLE 0x1820、V_OFF 0x810、system 0x432c0 均不变；H0_OFF 0xfc0e0→0xfc030（手动从 / 启动时 0xfc020）、CMD_HOLDER_OFF 0x27730→0x27680（0xfc020 时 0x27670）、libc leak delta -0x17482e0→-0x17492e0、leak[1489]-heap_lo 0x276c8→0x27618（0xfc020 时 0x27608）。\n"
             "- 坑：同一 RPM 二进制在 cwd=/ 与 cwd=/lab 启动时 H0/CMD/hr-heap_lo 差 0x10；run_v5r.sh 固定 cd /lab 后连续 5 次标定稳定 0xfc030/0x27680；换启动方式必须重标定。\n"
             "- 实弹：run1 heap=0x56d3cca77000 libc=0x759420f31000 yyyy=0x7128 target=2871 → PROOF /tmp/rce_proof 48B nginx:nginx uid=999(nginx)；run2 heap=0x5605c1a3f000 libc=0x7a750dfd9000 yyyy=0x6078 target=7860 → PROOF 成功；另早期 1 次（0xfc020/0x27670）成功，共 3/3。\n"
             "- 产物：c7lab/evidence/v5r_calib.log、v5r_run1.log、v5r_run2.log、v5r_rce_proof.txt、heapdump_v5r.bin.{runs.json,json}；scripts/scenario_v5r.py、run_v5r.sh、c7rpm_setup.sh；REPORT §3.18 + §4、findings PH10-RIFT-RPM-01（共 %d 条）、README §21、HANDOVER §3.1.1/§8、memory；同步 GitHub。\n"
             "- 结论：阶段 I 对源码构建与 EL7 RPM 构建均成立；目标配置不命中（§3.13），不能直接移植；零目标请求。\n"
             ) % len(json.loads(read(FINDINGS))["findings"])
    write(MEMORY, m + entry)
print("MEMORY updated:", "PH10-RIFT-RPM-01" in read(MEMORY))

ok = True
for name, p in [("REPORT", REPORT), ("README", README), ("HANDOVER", HANDOVER), ("MEMORY", MEMORY)]:
    hit = "PH10-RIFT-RPM-01" in read(p)
    print("verify %-8s: %s" % (name, hit)); ok = ok and hit
fd = json.loads(read(FINDINGS))
print("verify findings:", len(fd["findings"]), "last:", fd["findings"][-1]["id"])
print("ALL_OK:", ok)
