#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append the REMEDIATION_TX.md delivery pointer to REPORT/README/HANDOVER/memory/findings."""
import io
import json
import os
import sys
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.abspath(__file__))          # phase10_tx
RECON = os.path.dirname(ROOT)                              # recon_20261217
WS = os.path.dirname(RECON)
REPORT = os.path.join(ROOT, "REPORT.md")
FINDINGS = os.path.join(ROOT, "findings_phase10.json")
README = os.path.join(RECON, "README.md")
HANDOVER = os.path.join(RECON, "HANDOVER.md")
MEMORY = os.path.join(WS, ".workbuddy", "memory", "2026-12-17.md")
REMED = os.path.join(ROOT, "REMEDIATION_TX.md")

NOW = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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


assert os.path.exists(REMED)
rem_size = os.path.getsize(REMED)
print("REMEDIATION_TX.md bytes:", rem_size)

# ---------- REPORT.md ----------
r = read(REPORT)
bullet = ("- `phase10_tx/REMEDIATION_TX.md`：tx 线正式整改清单（P0–P3 优先级：TX-01/TX-02/messages 注入、PH10-01 nginx 升级 1.31.11+/1.30.9+、"
          "TX-03/05、PocketBase≥0.39.7、SSH/TLS 加固；残留清理 2 访客/2 工单/9 消息/7 上传；16 条回归验收断言；阶段 I/II 状态说明；2026-12-18）。\n")
if "REMEDIATION_TX.md" not in r:
    anchor = "\n## 5. 下一步"
    must(anchor in r, "REPORT anchor 5")
    r = r.replace(anchor, bullet + anchor, 1)
    next_anchor = "## 5. 下一步\n\n"
    must(next_anchor in r, "REPORT anchor 5 body")
    line = ("- **正式整改清单已交付**：`phase10_tx/REMEDIATION_TX.md`（P0 立即止血：TX-01 + PH10-MSG-INJ-01/IMPACT-01、TX-02、PH10-01；"
            "P1：TX-03、TX-05、CVE-PB-01/PH10-04、PH10-03+SSH、TX-06；P2/P3 与残留清理、16 条回归断言）。运营方按清单整改与复测；"
            "本文件交付后对目标无待执行动作。\n")
    r = r.replace(next_anchor, next_anchor + line, 1)
    write(REPORT, r)
print("REPORT updated:", "REMEDIATION_TX.md" in read(REPORT))

# ---------- findings_phase10.json ----------
data = json.loads(read(FINDINGS))
ids = [f.get("id") for f in data["findings"]]
if "PH10-REMEDIATION-01" not in ids:
    data["findings"].append({
        "id": "PH10-REMEDIATION-01",
        "title": "tx line formal remediation deliverable REMEDIATION_TX.md: P0-P3 prioritized checklist (TX-01/TX-02/PH10-MSG-INJ-01, PH10-01 nginx upgrade, TX-03/05, PB>=0.39.7, SSH/TLS), residual cleanup list, 16 regression assertions, stage I/II status",
        "ts_utc": NOW,
        "target_requests": 0,
        "writes": "none on target; local document only",
        "deliverable": "phase10_tx/REMEDIATION_TX.md",
        "bytes": rem_size,
        "priority_map": {
            "P0": ["TX-01", "PH10-MSG-INJ-01", "PH10-MSG-IMPACT-01", "TX-02", "PH10-01"],
            "P1": ["TX-03", "TX-05", "CVE-PB-01", "PH10-04", "PH10-03", "TX-06"],
            "P2": ["TX-04", "TX-OBS-4", "attachments/privacy", "TLS", "rate-limit/audit"],
            "P3": ["guest-token-model", "gateway-authoritative-scoping", "PB-rules", "admin-isolation", "EOL-migration", "key-rotation"]
        },
        "residual_cleanup": {
            "visitors": ["wvnj5nfobf3u6j2", "7dhzvvyjownn8lw"],
            "tickets": ["gupwc8nxd7y87t1", "93gfmexo7i1099s"],
            "messages": 9,
            "uploads": 7
        },
        "regression_assertions": 16,
        "covers": ["TX-01", "TX-02", "TX-03", "TX-04", "TX-05", "TX-06", "CVE-PB-01", "CVE-PB-02",
                   "PH10-01", "PH10-02", "PH10-03", "PH10-04", "PH10-05", "PH10-MSG-INJ-01",
                   "PH10-MSG-IMPACT-01", "PH10-ROUTEDIFF-01", "PH10-ONLINE-TRIGGER-01",
                   "PH10-RIFT-LAB-01", "PH10-STAGE2-01", "PH10-STAGE2-02"],
        "status": "DELIVERED"
    })
    write(FINDINGS, json.dumps(data, ensure_ascii=False, indent=2))
print("findings count:", len(json.loads(read(FINDINGS))["findings"]))

# ---------- README.md ----------
rd = read(README)
if "REMEDIATION_TX.md" not in rd:
    anchor = "\n## 21. 阶段十四（bbr 专线）"
    must(anchor in rd, "README anchor")
    rb = ("- **整改清单交付（`phase10_tx/REMEDIATION_TX.md`，2026-12-18）**：tx 线正式整改清单——P0（24h）：TX-01 + PH10-MSG-INJ-01/IMPACT-01 网关 filter 作用域、TX-02 未绑定工单接管/明文手机号、PH10-01 nginx 升级 1.31.11+/1.30.9+（或关闭 h2 止血）；"
          "P1（7d）：TX-03 字段白名单、TX-05 上传白名单/鉴权下载、PocketBase≥0.39.7、PH10-03+SSH 限源/禁密码/弱算法、TX-06 归一化 `$uri` 规则；"
          "P2（30d）：TX-04 关闭 users 注册、TX-OBS-4 验证码/锁定清零、附件与 privacy 限速、TLS 1.2+/HSTS、CentOS 7 EOL 迁移；P3 治本（访客签名令牌、网关权威作用域、PB 默认拒绝规则、管理端隔离、CI 回归）；"
          "附残留清理清单（2 访客 / 2 测试工单 / 9 测试消息 / 7 上传文件）与 16 条回归验收断言；阶段 I/II 仅本地证明、线上无待执行动作。\n")
    rd = rd.replace(anchor, rb + anchor, 1)
    write(README, rd)
print("README updated:", "REMEDIATION_TX.md" in read(README))

# ---------- HANDOVER.md ----------
hd = read(HANDOVER)
old_row = "| tx 修复建议交付 | 已具备内容（TX-01/02/03/05、PH10-MSG-INJ-01、nginx 升级到 1.31.11+/1.30.9+、SSH 限制源 IP） | 可整理为正式整改清单 |"
new_row = "| tx 修复建议交付 | **已交付**：`phase10_tx/REMEDIATION_TX.md`（P0–P3 整改清单：TX-01/TX-02/messages 注入、PH10-01 nginx 升级、TX-03/05、PB≥0.39.7、SSH/TLS；残留清理清单；16 条回归断言；阶段 I/II 状态说明；2026-12-18） | 运营方按清单整改与复测；对目标无待执行动作 |"
if old_row in hd:
    hd = hd.replace(old_row, new_row, 1)
elif "REMEDIATION_TX.md" not in hd:
    must(False, "HANDOVER row anchor")
idx_old = "2. `recon_20261217/phase10_tx/REPORT.md` — tx 线全部细节（§0 总表；§3.7 速度；§3.8 出口；§3.9 其他 CVE；§3.10 root 链；§3.11–§3.14 最后四轮线上结果）。"
idx_new = "2. `recon_20261217/phase10_tx/REPORT.md` — tx 线全部细节（§0 总表；§3.7 速度；§3.8 出口；§3.9 其他 CVE；§3.10 root 链；§3.11–§3.16 线上结果与本地阶段 I/II）；正式整改清单：`recon_20261217/phase10_tx/REMEDIATION_TX.md`。"
if idx_old in hd and "REMEDIATION_TX.md" not in hd.split("## 7.")[0]:
    hd = hd.replace(idx_old, idx_new, 1)
write(HANDOVER, hd)
print("HANDOVER updated:", "REMEDIATION_TX.md" in read(HANDOVER), "| row:", "已交付" in read(HANDOVER))

# ---------- memory ----------
m = read(MEMORY)
if "REMEDIATION_TX.md" not in m:
    entry = ("\n## 2026-12-18 tx 线正式整改清单交付（REMEDIATION_TX.md，目标零请求）\n"
             "- 文件：`recon_20261217/phase10_tx/REMEDIATION_TX.md`（约 %d B）；按「先止血、再堵面、后治本」编排，每条含整改动作与可复测断言（curl 模板用 TARGET/VISITOR/TICKET/ENDPOINT/PAYLOAD 占位）。\n"
             "- P0（24h）：TX-01 + PH10-MSG-INJ-01/IMPACT-01（网关丢弃客户端 filter，服务端强制 tickets user_id / messages ticket IN 自有工单；PB rule 兜底；附件归属）；TX-02（user_id 服务端写入、禁止 PATCH、历史空绑定工单管理端回填、privacy/ticket 归属校验）；PH10-01（nginx 升 1.31.11+/1.30.9+，升级前关 h2 止血；同批 137663/141128/141133/123633/123634/118899/125283）。\n"
             "- P1（7d）：TX-03 字段白名单；TX-05 上传白名单+魔数+鉴权下载；CVE-PB-01/PH10-04 PocketBase>=0.39.7；PH10-03+SSH（限源 IP、禁密码、关弱算法、kex-strict）；TX-06 归一化 $uri 规则。\n"
             "- P2（30d）：TX-04 关 users 注册；TX-OBS-4 服务端验证码+锁定到期清零+运营清零 fails=6；附件/privacy 限速审计；TLS1.2+/HSTS/关 2083/8443 或限源；CentOS 7 EOL 迁移。P3：访客签名令牌替代记录 id、网关权威作用域、PB 默认拒绝规则、管理端隔离、CI 回归、密钥轮换。\n"
             "- 残留清单：2 访客（wvnj5nfobf3u6j2、7dhzvvyjownn8lw）、2 测试工单（gupwc8nxd7y87t1、93gfmexo7i1099s）、9 测试消息、7 上传文件（表列 id/文件名）；已删 users 测试账号；16 条回归断言（§6）。\n"
             "- 文档同步：REPORT.md §4/§5 指针、findings_phase10.json 新增 PH10-REMEDIATION-01（共 %d 条）、README.md §21 条目、HANDOVER.md §8 行与 §6 索引、本 memory。\n"
             "- 状态：阶段 I/II 仅本地证明（线上配置不命中、阶段 II 无链）；交付后对目标无待执行动作；任何线上复测/触发需另行批准且保持 VPS 104.248.156.75 单出口。\n"
             ) % (rem_size, len(json.loads(read(FINDINGS))["findings"]))
    write(MEMORY, m + entry)
print("MEMORY updated:", "REMEDIATION_TX.md" in read(MEMORY))

# ---------- verify ----------
ok = True
for name, p, token in [("REPORT", REPORT, "REMEDIATION_TX.md"), ("README", README, "REMEDIATION_TX.md"),
                       ("HANDOVER", HANDOVER, "REMEDIATION_TX.md"), ("MEMORY", MEMORY, "REMEDIATION_TX.md")]:
    hit = token in read(p)
    print("verify %-8s: %s" % (name, hit))
    ok = ok and hit
print("verify findings:", len(json.loads(read(FINDINGS))["findings"]), "last id:", json.loads(read(FINDINGS))["findings"][-1]["id"])
print("ALL_OK:", ok)
