#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import io, os

ROOT = r"C:/Users/austin/WorkBuddy/spaces/2026_12_15_22-01-34"
REC = os.path.join(ROOT, "recon_20261217")


def rw(path, fn):
    with io.open(path, "r", encoding="utf-8") as f:
        s = f.read()
    s2 = fn(s)
    if s2 != s:
        with io.open(path, "w", encoding="utf-8", newline="") as f:
            f.write(s2)
        print("updated", path)
    else:
        print("nochange", path)


readme_bullet = (
    "- **PHASE32-B（TX nginx worker SELinux 运行态画像，2026-12-18 14:35–14:45 UTC，目标零请求）**："
    "授权方主机只读快照未提供（工作区 / `.workbuddy/` / VPS `/root` 核查无输入）→ 9 项全 `UNKNOWN`，"
    "`unconfined_t` 启动条件 = `UNKNOWN`；不从 SSH banner / nginx 版本推断 SELinux 域。产出 "
    "`phase32b/REPORT.md`、`phase32b/runtime_snapshot.json`（9 项模板 + `lab_baseline` 单列）、"
    "`phase32b/root_boundary_matrix.md`（B1–B11 迁移矩阵 + 判定表 + 禁止推断清单）、"
    "`phase32b/collect_host_snapshot.sh`（只读 9 段采集，无写/无服务变更/无网络）。"
    "恒真结论 B11：root 链仍 0，`unconfined_t` 仅为阶段 II 放大器。\n"
)

handover_row = (
    "| PHASE32B-01 | 待输入（UNKNOWN） | TX nginx worker SELinux 运行态画像：授权方主机只读快照未提供，"
    "`/etc/os-release`+`uname`、`getenforce`、master/worker context、启动方式（systemd/PM2/面板）、"
    "polkit/sudo/PackageKit/kernel/glibc 版本、`httpd_tmp_exec`、worker UID/GID/Cap、PackageKit 状态 "
    "9 项全部 UNKNOWN；`unconfined_t` 启动条件 = UNKNOWN；不据 SSH banner/nginx 版本推断域 | "
    "目标零请求；仅本地文档；待操作者在主机执行 `phase32b/collect_host_snapshot.sh` 回传只读输出 | "
    "`phase32b/REPORT.md`、`phase32b/runtime_snapshot.json`、`phase32b/root_boundary_matrix.md`、"
    "`phase32b/collect_host_snapshot.sh` |\n"
)


def upd_readme(s):
    lines = s.splitlines(keepends=True)
    if "PHASE32-B（TX nginx worker SELinux 运行态画像" in s:
        return s
    # insert before the second "## 21. " heading (bbr 阶段十四), i.e. after line index 300
    idx = None
    for i, ln in enumerate(lines):
        if i > 300 and ln.startswith("## 21. "):
            idx = i
            break
    if idx is None:
        raise SystemExit("README anchor not found")
    # back up over blank lines so bullet sits right after previous bullet block
    j = idx
    while j > 0 and lines[j - 1].strip() == "":
        j -= 1
    lines.insert(j, readme_bullet)
    return "".join(lines)


def upd_handover(s):
    if "PHASE32B-01" in s:
        return s
    lines = s.splitlines(keepends=True)
    idx = None
    for i, ln in enumerate(lines):
        if "PH10-VM310-HTTPD-01" in ln and "vm310_httpd_reach_20261218.txt" in ln:
            idx = i
            break
    if idx is None:
        raise SystemExit("HANDOVER anchor not found")
    lines.insert(idx + 1, handover_row)
    return "".join(lines)


def upd_memory(s):
    if "PHASE32-B" in s:
        return s
    return s + (
        "\n## 2026-12-18 22:35–22:45 CST PHASE32-B TX nginx worker SELinux 运行态画像（目标零请求）\n"
        "- 操作者要求只使用授权方主机只读快照确认 38.55.99.8 是否具备实验室 nginx unconfined_t 启动条件；"
        "工作区 / .workbuddy / VPS /root 核查无快照输入 → 9 项全 UNKNOWN，unconfined_t 条件 UNKNOWN。\n"
        "- 交付：phase32b/REPORT.md、runtime_snapshot.json（snapshot.status=NOT_PROVIDED，9 项模板 + lab_baseline "
        "单列 LAB_VM310_NOT_TARGET）、root_boundary_matrix.md（B1–B11 迁移矩阵 + 判定表 + 禁止推断清单）、"
        "collect_host_snapshot.sh（纯只读 9 段采集，bash -n 通过）。\n"
        "- 恒真结论 B11：root 链仍 0，unconfined_t 仅为阶段 II 放大器；不据 SSH banner/nginx 版本推断域。"
        "README §21、HANDOVER §8 已加行。\n"
    )


rw(os.path.join(REC, "README.md"), upd_readme)
rw(os.path.join(REC, "HANDOVER.md"), upd_handover)
rw(os.path.join(ROOT, ".workbuddy", "memory", "2026-12-17.md"), upd_memory)
