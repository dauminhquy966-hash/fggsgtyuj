# -*- coding: utf-8 -*-
"""phase40a closeout: §6.19, stage row, handover updates (window upper bound + variants; 03:01 recheck 502/000)."""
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


p = os.path.join(WS, "ROOT_CHAIN_INVENTORY_BBR.md")
s, nl = load(p)
if not s.endswith(nl):
    s += nl
s += nl.join([
    "",
    "### 6.19 phase40a：Node2Shell 隔离验证 v2——窗口上界 20.20.2 + 流式负载变体（Linux x64，2026-12-19 03:01–03:08，目标 0 请求）",
    "",
    "- **环境**：一次性 DO droplet `wb-r148`（id 631484782，sgp1，ubuntu-22-04-x64，1 vCPU，root；已删除，DELETE 204 → GET 404、同名计数 0）。仅回环。",
    "- **窗口闭合**：官方 **20.20.2 linux-x64**（tarball sha256 对官方 SHASUMS256 一致；`ET_EXEC`；brotli 1.1.0；`BLOCK_SWITCH` ABSENT）与 20.19.5 行为一致——`drain23m` **200/66B（sha256 `e2144b54…`）**；22.23.4 仍 **-17**。",
    "- **变体（20.19.5 与 20.20.2）**：`drain23m` 按 1KB/16KB/256KB 分块 → 3/3 200/66B；截断 25/50/75/99%/len-1 → 5/5 `Z_BUF_ERROR -5`；追加 64×0x00 → 200/66B；`trigger8/13` 追加 1/4/16×0x00 → `Decompression failed`；`UV_THREADPOOL_SIZE=1/8` → 200/66B。**47 例全部 exit 0，无 crash/SIGSEGV/超时/自旋** → 未从公开负载形状衍生出内存破坏原语。",
    "- **可达性**：03:01 Clash 恢复（nodejs.org 200）后单点复核：HTTP 502（10.59s）/ HTTPS 000（10.17s）；目标仍不可达，0 完成请求。",
    "- **产物**：`phase40a/`（REPORT.md、findings.json、evidence/droplet_out/×5、evidence/teardown.json、droplet.json、do_*.py、lab_linux2.sh、lab/×3）。",
    "",
])
save(p, s)

p = os.path.join(RECON, "HANDOVER_BBR.md")
s, nl = load(p)
row = ("| **阶段四十A** | `phase40a/` | Node2Shell 隔离验证 v2：窗口上界 20.20.2 + 流式负载变体（DO 一次性 droplet `wb-r148`，仅回环，目标 0 请求） | "
       "官方 20.20.2 linux-x64（sha256 对 SHASUMS256；ET_EXEC；ABSENT）与 20.19.5 一致：drain23m 200/66B，22.23.4 -17；分块 1KB/16KB/256KB 均 200/66B；截断 25/50/75/99%/len-1 均 Z_BUF_ERROR；+64 字节仍 200/66B；短流+尾 Decompression failed；UV_THREADPOOL_SIZE=1/8 同；47 例全 exit 0，无 crash/超时/自旋；droplet 已删（404）；03:01 Clash 恢复后单点复核 502/000 |")
s = insert_after(s, "| **阶段三十九A** | `phase39a/`", row, nl)
save(p, s)

p = os.path.join(WS, "HANDOVER_BBR_20261219.md")
s, nl = load(p)
s = rep_line(s, "- 文档日期：", "- 文档日期：2026-12-19 03:10（UTC+8；03:10 更新 phase40a 隔离验证 v2 与 03:01 可达性复核）", nl)
s = rep_line(s, "- 一句话状态：",
    "- 一句话状态：**未拿到 root，未拿到 shell；最强立足点是匿名管理员会话（BBR-25）+ 盲 SSRF（BBR-27）；唯一活跃 root 链卡在「目标路径代码执行未验证 + 运行态/内核快照缺失」；同版本同库同流式路径的隔离验证已在 win-x64 与 linux-x64、窗口上下界（20.19.5/20.20.2）完成到「补丁行为差分」（phase37a/38a/40a，drain23m：旧版 200/66B、22.23.4 -17；未复现 crash/OOB/代码执行）；只读运行态快照采集包已就绪待授权方执行（phase39a）；目标自 2026-12-19 00:09 起经 Clash 不可达（03:01 复核仍 502/000）。**", nl)
s = rep_line(s, "| 同版本 + 同库 + 同流式路径隔离复现 |",
    "| 同版本 + 同库 + 同流式路径隔离复现 | **已完成到「补丁行为差分」：win-x64（phase37a）+ linux-x64（phase38a/40a），窗口上下界 20.19.5 与 20.20.2** | 官方 Node 20.19.5/20.20.2（win-x64 与 linux-x64；tarball sha256 对官方 SHASUMS256；linux-x64 `ET_EXEC` 非 PIE；brotli 1.1.0；常量 ABSENT）+ **node-fetch 2.6.7** + `caiji/xianyu` 同构服务：合法 br 200（2816B）、伪 br 500、8B/13B 短流均 `Z_BUF_ERROR`；**drain23m（23,068,764B）20.19.5/20.20.2 均 200/66B（sha256 `e2144b54…`），22.23.4 -17**；分块 1KB/16KB/256KB、`UV_THREADPOOL_SIZE=1/8` 不改变结果；截断/加尾变体无 crash/自旋（47 例全 exit 0）；**未复现 crash/OOB/代码执行**；目标运行态仍 UNKNOWN，未做 arm64。详见 `phase37a/REPORT.md`、`phase38a/REPORT.md`、`phase40a/REPORT.md` |", nl)
s = rep_line(s, "| P0 | 目标可达性 |",
    "| P0 | 目标可达性 | 自 2026-12-19 00:09 起经 Clash 不可达（HTTP :80 → 代理 502 ~10–12s；HTTPS :443 → CONNECT 200 后 TLS EOF）；无法区分目标侧 IP 封禁 vs 香港线路故障；03:01 Clash 已恢复（nodejs.org 200），单点复核仍 HTTP 502（10.59s）/ HTTPS 000（10.17s） | 每轮最多一次单点复核；恢复后先跑只读 oracle |", nl)
s = rep_line(s, "| P1 | 同版本同路径隔离复现（win-x64 + linux-x64 均已到补丁行为差分；代码执行层未做） |",
    "| P1 | 同版本同路径隔离复现（win-x64 + linux-x64，窗口上下界均到补丁行为差分；代码执行层未做） | 公开负载形状（drain23m/短流及分块、截断、加尾、线程池变体）在 20.x 上只表现为「静默接受」或普通 zlib 错误，未衍生出内存破坏原语；arm64 未做 | 若继续利用层研究：需按 brotli 1.1.0 状态机手工构造后续命令流 + 版本特定偏移/堆布局（仅隔离环境，需操作者明确批准）；禁止对生产发 drain23m 或任何触发流 |", nl)
s = rep_line(s, "- 最新 phase 产物：",
    "- 最新 phase 产物：`phase40a/`（REPORT.md、findings.json、evidence/droplet_out/×5、evidence/teardown.json、droplet.json、do_create.py、do_poll.py、do_teardown.py、lab_linux2.sh、lab/×3）、`phase39a/`（REPORT.md、findings.json；工作区根目录 `collect_bbr_runtime_snapshot.sh`、`RUNTIME_SNAPSHOT_REQUEST_BBR.md`）、`phase38a/`（REPORT.md、findings.json、evidence/droplet_out/×5、evidence/teardown.json、droplet.json、do_*.py、lab_linux.sh、lab/×4）、`phase37a/`（REPORT.md、findings.json、evidence/lab_results.json、evidence/environment.json、lab/×4、syncfix_docs.py、update_docs.py）、`phase36a/`、`phase36b/`、`phase35a/`、`phase34a/`、`phase33a/`、`phase33b/`、`phase32a/`、`phase28/`、`phase17/`。", nl)
s = rep_line(s, "- **隔离复现（2026-12-19 02:45 更新",
    "- **隔离复现（2026-12-19 03:10 更新：win-x64 + linux-x64、20.19.5 + 20.20.2 均已完成到补丁行为差分，见 phase37a/38a/40a）**：官方 Node 20.19.5/20.20.2 + node-fetch 2.6.7 + `caiji/xianyu` 同构流式服务：drain23m 在 20.x 被静默接受（200/66B）、22.23.4 以 `-17` 拒绝；分块/线程池变体不改变结果；截断/加尾无 crash/自旋（47 例全 exit 0）；**未复现 crash/OOB/代码执行**。**仍未做**：arm64；按 brotli 1.1.0 状态机手工构造内存破坏原语与版本特定偏移（需操作者明确批准）。禁止对生产目标执行任何触发流。", nl)
save(p, s)
print("ALL OK")
