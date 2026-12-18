# -*- coding: utf-8 -*-
"""phase39a closeout: add §6.18, append stage row, update handover (snapshot package ready, Clash status)."""
import os

RECON = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WS = "C:/Users/austin/WorkBuddy/2026-12-17-18-25-37"


def load(p):
    b = open(p, "rb").read()
    return b.decode("utf-8"), ("\r\n" if b"\r\n" in b else "\n")


def save(p, s):
    open(p, "wb").write(s.encode("utf-8"))
    print("WROTE", p, len(s))


def rep_line(s, prefix, new_line, nl):
    lines = s.split(nl)
    hits = [i for i, l in enumerate(lines) if l.startswith(prefix)]
    if len(hits) != 1:
        raise SystemExit("LINE FAIL (%d hits): %r" % (len(hits), prefix[:80]))
    lines[hits[0]] = new_line
    return nl.join(lines)


def insert_after(s, prefix, new_line, nl):
    lines = s.split(nl)
    hits = [i for i, l in enumerate(lines) if l.startswith(prefix)]
    if len(hits) != 1:
        raise SystemExit("INSERT FAIL (%d hits): %r" % (len(hits), prefix[:80]))
    lines.insert(hits[0] + 1, new_line)
    return nl.join(lines)


# 1) ROOT_CHAIN_INVENTORY_BBR.md
p = os.path.join(WS, "ROOT_CHAIN_INVENTORY_BBR.md")
s, nl = load(p)
if not s.endswith(nl):
    s += nl
s += nl.join([
    "",
    "### 6.18 phase39a：只读运行态快照采集包（给授权方）（2026-12-19 02:52–03:00，目标 0 请求）",
    "",
    "- **产物**：工作区根目录 `collect_bbr_runtime_snapshot.sh`（109 行，只读：A 主机/内核/包/模块/sysctl → B Node 进程定位与身份（Uid/CapEff/Seccomp/NoNewPrivs/cgroup/ns/环境变量白名单/systemd Restart）→ C Node 二进制与运行时（`-v`、`process.versions`、`BLOCK_SWITCH`、`readelf -h` 的 ET_EXEC/ET_DYN、NEEDED、ldd、`dpkg -S`、sha256）→ D 容器边界（docker ps/inspect、docker.sock）→ E 可选：package.json/lockfile 的 node-fetch 版本行，不导源码）；`RUNTIME_SNAPSHOT_REQUEST_BBR.md`（给授权方的一页请求与判定映射）。无写操作/无安装/无重启/无网络；不采集用户数据、完整环境变量、token、源码。",
    "- **判定映射**：node∈20.19.5–20.20.2 且 `block_switch=ABSENT` 且 `ET_EXEC` → 版本+路径+构建坐实；`-17` 或已修版本 → 链关闭；`Uid=0` 非容器 → RCE=宿主 root；非 root 非容器 → 内核分支按 A 段（Dirty Wrap 条件候选 / SCTPhantom 视包版本）；容器内 → 看 privileged/docker.sock；`Restart`/restart policy → 能否重试。",
    "- **可达性**：02:54 Clash `127.0.0.1:7897` 端口在监听（pid 4632）但上游超时（经代理访问 nodejs.org 6s 000）→ 未走直连、未对目标发请求；最近成功复核仍为 02:19（HTTP 502 / HTTPS 000）。",
    "- **下一步**：把采集包转授权方执行回传 → 按映射出判定；Clash 恢复后每轮一次单点复核；内存破坏原语/偏移研究需操作者明确批准，本轮未做。",
    "",
])
save(p, s)

# 2) long HANDOVER_BBR.md
p = os.path.join(RECON, "HANDOVER_BBR.md")
s, nl = load(p)
row = ("| **阶段三十九A** | `phase39a/` | 只读运行态快照采集包（给授权方）+ 可达性状态记录（目标 0 请求） | "
       "`collect_bbr_runtime_snapshot.sh`（只读：主机/内核/包/模块/sysctl、Node 进程身份与 cgroup/ns/systemd、Node 运行时常量与 ELF/NEEDED/ldd/dpkg/sha256、容器边界、可选 lockfile 版本行；无写/无安装/无重启/无网络；env 仅白名单）；"
       "`RUNTIME_SNAPSHOT_REQUEST_BBR.md`（运行方式、采集/不采集清单、判定映射）；02:54 Clash 7897 监听但上游超时（nodejs.org 6s 000）→ 未复核目标、未直连；最近复核仍 02:19 502/000 |")
s = insert_after(s, "| **阶段三十八A** | `phase38a/`", row, nl)
save(p, s)

# 3) HANDOVER_BBR_20261219.md
p = os.path.join(WS, "HANDOVER_BBR_20261219.md")
s, nl = load(p)
s = rep_line(s, "- 文档日期：", "- 文档日期：2026-12-19 03:00（UTC+8；03:00 更新 phase39a 快照采集包与 Clash 状态）", nl)
s = rep_line(s, "- 一句话状态：",
    "- 一句话状态：**未拿到 root，未拿到 shell；最强立足点是匿名管理员会话（BBR-25）+ 盲 SSRF（BBR-27）；唯一活跃 root 链卡在「目标路径代码执行未验证 + 运行态/内核快照缺失」；同版本同库同流式路径的隔离验证已在 win-x64 与 linux-x64 官方构建完成到「补丁行为差分」（phase37a/38a）；只读运行态快照采集包已就绪待授权方执行（phase39a）；目标自 2026-12-19 00:09 起经 Clash 不可达（02:19 复核 502/000；02:54 Clash 端口在监听但上游超时，未复核）。**", nl)
s = rep_line(s, "| P0 | 目标可达性 |",
    "| P0 | 目标可达性 | 自 2026-12-19 00:09 起经 Clash 不可达（HTTP :80 → 代理 502 ~10–12s；HTTPS :443 → CONNECT 200 后 TLS EOF）；无法区分目标侧 IP 封禁 vs 香港线路故障；最近成功复核 02:19 仍 HTTP 502（11.65s）/ HTTPS 000（10.32s）；02:54 Clash `127.0.0.1:7897` 端口在监听（pid 4632）但上游超时（nodejs.org 6s 000），未复核、未直连 | 每轮最多一次单点复核；恢复后先跑只读 oracle |", nl)
s = rep_line(s, "| P0 | 运行态快照（授权方） |",
    "| P0 | 运行态快照（授权方） | 未提供；**采集包已就绪**：工作区根目录 `collect_bbr_runtime_snapshot.sh` + `RUNTIME_SNAPSHOT_REQUEST_BBR.md`（phase39a） | 转授权方执行 `sudo bash collect_bbr_runtime_snapshot.sh > snapshot.txt 2>&1` 并回传；按 `RUNTIME_SNAPSHOT_REQUEST_BBR.md` 判定映射出结论（命令来源 phase34b §5 / phase36b §3.3 / phase32a A–E） |", nl)
s = rep_line(s, "- 最新 phase 产物：",
    "- 最新 phase 产物：`phase39a/`（REPORT.md、findings.json；工作区根目录另见 `collect_bbr_runtime_snapshot.sh`、`RUNTIME_SNAPSHOT_REQUEST_BBR.md`）、`phase38a/`（REPORT.md、findings.json、evidence/droplet_out/×5、evidence/teardown.json、droplet.json、do_create.py、do_poll.py、do_teardown.py、lab_linux.sh、lab/×4）、`phase37a/`（REPORT.md、findings.json、evidence/lab_results.json、evidence/environment.json、lab/×4、syncfix_docs.py、update_docs.py）、`phase36a/`（REPORT.md、findings.json、applicability_matrix.json、evidence/×2）、`phase36b/`（REPORT.md、findings.json、kernel_candidate_audit.json、evidence/×9）、`phase35a/`（版本指纹矩阵 + `p35a_version_oracle.py`）、`phase34a/`（`p34a_client_fingerprint.py`）、`phase33a/`（结论 C + 隔离复现设计）、`phase33b/`、`phase32a/`、`phase28/`、`phase17/`。", nl)
s = rep_line(s, "- **授权方给快照**：",
    "- **授权方给快照**：把 `collect_bbr_runtime_snapshot.sh` 与 `RUNTIME_SNAPSHOT_REQUEST_BBR.md` 转给授权方，在目标上 `sudo bash collect_bbr_runtime_snapshot.sh > snapshot.txt 2>&1` 后回传；按 `RUNTIME_SNAPSHOT_REQUEST_BBR.md` 判定映射一次出结论（Node 版本/常量/PIE/构建来源、进程身份与容器边界、重启策略、内核与 tls/sctp 模块）。", nl)
save(p, s)
print("ALL OK")
