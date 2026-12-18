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


readme_bullets = (
    "- **PHASE33-TX-A（TX 自定义 RCS 管理面与服务端入口专项，2026-12-18 15:10–15:50 UTC，目标零请求）**："
    "汇总 49+ 面板 chunk 与既有黑盒证据，产出 **61 端点矩阵**（37 gateway_admin / 9 public / 3 auth / 2 visitor / 9 PB collections / 1 files；50 已只读实测、11 未测）。"
    "结论：匿名 0 exec 入口；已认证管理功能仅 CRUD/配置/日志/统计/清空（`data/purge` 破坏性但非 RCE），无命令执行/任务调度/备份恢复/SQL 控制台；"
    "应用层缺陷（TX-01/02/03、MSG-INJ、TX-05）无已证高权消费 sink；`rcs_uploads` 无服务端扩展名白名单（html/svg/html.png 可传）但非图片强制 attachment+nosniff+CSP、无服务端执行；"
    "admin gate 为约 30 天 bearer（localStorage + 非 HttpOnly cookie），服务端 TTL/绑定/吊销/角色校验因缺 Go 源码 UNVERIFIED。"
    "交付 `phase33_tx_a/{REPORT.md, endpoint_matrix.json, authz_matrix.md, upload_storage_audit.md, dataflow_map.md, findings.json, build_endpoint_matrix.py}`（PH33A-01..07，0 新增可利用，root 链 0）。\n"
    "- **PHASE33-TX-B（TX 线上运行时身份与 Stage II 提权条件核验，2026-12-18 15:54–15:58 UTC，目标零请求）**："
    "仍无授权方主机只读快照（工作区/`.workbuddy/`/VPS `/root` 核查；`phase33b/` 属 bbr 专线未引用）→ 12 项全 `UNKNOWN`，不伪造 snapshot、不把 UNKNOWN 当安全配置。"
    "A worker 域 UNKNOWN；B SELinux 状态 UNKNOWN；C PackageKit 存在/版本 UNKNOWN；D PwnKit/PackageKit 均未确认（lab 完全 root 分支均需 `unconfined_t`；`httpd_t`+Enforcing 下 PwnKit 被 `httpd_tmp_exec=off` 阻断、PackageKit 被 D-Bus 拒、sudo 无域转换）；"
    "E 若 Stage II 有候选，Stage I 必须提供 **nginx worker 进程/域内代码执行**（同 UID/GID/域/caps/NoNewPrivs/Seccomp），应用层数据访问不满足。"
    "PackageKit 区间已更正为 `1.0.2–1.3.4`（修复 `1.3.5`，发行版回补另核）。"
    "交付 `phase33_tx_b/{REPORT.md, runtime_snapshot.json, lpe_compatibility_matrix.json, root_boundary_decision.md}`；复用 `phase32b/collect_host_snapshot.sh` 只读采集；root 链 0。\n"
)

handover_rows = (
    "| PHASE33A-01 | 已做（只读分析，目标零请求） | TX 自定义 RCS 管理面/服务端入口专项：61 端点矩阵（37 admin/9 public/3 auth/2 visitor/9 PB/1 files），"
    "匿名 0 exec、管理面仅 CRUD/配置/日志/purge（非 RCE）、应用层缺陷无已证 exec sink、`rcs_uploads` 无服务端白名单但无执行、gate 为 30 天 bearer 且服务端校验 UNVERIFIED；"
    "缺 Go 源码/PB rules/部署配置 → 服务端 authz/digest/hook 不可审 | 无线上动作；待运营/授权方交付 Go 网关源码、`pb_migrations`/collection rules、`nginx -T`、Go 进程 unit | "
    "`phase33_tx_a/REPORT.md`、`endpoint_matrix.json`、`authz_matrix.md`、`upload_storage_audit.md`、`dataflow_map.md`、`findings.json` |\n"
    "| PHASE33B-01 | 待输入（UNKNOWN） | TX 线上运行时身份与 Stage II 条件核验：无主机快照 → worker 域 / SELinux 状态 / `httpd_tmp_exec` / polkit / sudo / PackageKit / caps 等 12 项全 UNKNOWN；"
    "PwnKit 与 PackageKit 在真实 worker 上均未确认适用（lab 完全 root 分支需 `unconfined_t`）；若 Stage II 有候选，Stage I 必须是 worker 域内代码执行 | "
    "目标零请求；主机管理员只读运行 `phase32b/collect_host_snapshot.sh` 并回传输出（回传前去 token）；若实测 `httpd_t`+Enforcing 不再复跑 PwnKit/PackageKit/sudo | "
    "`phase33_tx_b/REPORT.md`、`runtime_snapshot.json`、`lpe_compatibility_matrix.json`、`root_boundary_decision.md` |\n"
)

memory_block = (
    "\n## 2026-12-18 23:10–23:58 CST PHASE33-TX-A 管理面/服务端入口专项 + PHASE33-TX-B 运行时身份与 Stage II 条件（目标零请求）\n"
    "- PHASE33-TX-A：建 61 端点矩阵（37 gateway_admin / 9 public / 3 auth / 2 visitor / 9 PB collections / 1 files；50 只读实测、11 未测）；"
    "匿名 0 exec 入口，管理面仅 CRUD/配置/日志/统计/`data/purge`（破坏性非 RCE），无命令执行/调度/备份/SQL 控制台；"
    "TX-01/02/03、MSG-INJ、TX-05 无已证高权 sink（前端仅 React 文本节点）；`rcs_uploads` 无服务端扩展名白名单但非图片强制 attachment+nosniff+CSP、无服务端执行；"
    "admin gate ≈30 天 bearer（localStorage+非 HttpOnly cookie），服务端 TTL/绑定/吊销/角色校验因缺 Go 源码 UNVERIFIED。交付 phase33_tx_a/{REPORT.md, endpoint_matrix.json, authz_matrix.md, upload_storage_audit.md, dataflow_map.md, findings.json, build_endpoint_matrix.py}（PH33A-01..07，root 链 0）。\n"
    "- PHASE33-TX-B：无主机只读快照（工作区/.workbuddy/VPS /root 核查；phase33b/ 为 bbr 专线不引用）→ 12 项全 UNKNOWN；不伪造 snapshot。"
    "A worker 域 UNKNOWN、B SELinux UNKNOWN、C PackageKit 存在/版本 UNKNOWN、D PwnKit/PackageKit 均未确认（lab 完全 root 均需 unconfined_t；httpd_t+Enforcing 下 PwnKit 被 httpd_tmp_exec=off 阻断、PackageKit D-Bus 拒、sudo 无域转换）、"
    "E Stage I 必须提供 worker 进程/域内代码执行。交付 phase33_tx_b/{REPORT.md, runtime_snapshot.json, lpe_compatibility_matrix.json, root_boundary_decision.md}；复用 phase32b/collect_host_snapshot.sh（sha256 3bee0437…）。\n"
    "- 文档：phase10_tx/REPORT.md §3.30/§3.31、README §21、HANDOVER §8 加行；PackageKit 区间已在 phase32b 三件与 CVE_GAP_HUNT 更正为 1.0.2–1.3.4（修复 1.3.5）。\n"
)

tx_report_add = (
    "\n## 3.30 自定义 RCS 管理面与服务端入口专项（PHASE33-TX-A，2026-12-18 15:10–15:50 UTC，目标零请求）\n\n"
    "完整交付：`phase33_tx_a/REPORT.md`、`endpoint_matrix.json`、`authz_matrix.md`、`upload_storage_audit.md`、`dataflow_map.md`、`findings.json`（PH33A-01..07）。\n\n"
    "- **端点矩阵**：61 条（gateway_admin 37 / gateway_public 9 / gateway_auth 3 / gateway_visitor 2 / pb_collection 9 / pb_files 1），基于 49+ 面板 chunk 与既有黑盒证据（`panel_api_matrix_20261218.json`、`gw_disc_20261218.json`、`post_auth_matrix_20261218.txt`、`edge_probe2_20261218.txt`、`pb_route_diff_20261218.txt`）；50 条已只读实测、11 条未测。\n"
    "- **认证/授权**：客户端验证码/节流/UA 黑名单/`navigator.webdriver`/本地失败计数/隐藏路径均非服务端边界；服务端锁定契约存在（`lock-state` 返回 fails/lockedUntil/enabled）但执行点 UNKNOWN。gate 由 `login-submit` 签发（含 exp），客户端存 localStorage `rcs_admin_gate_v1` + cookie `rcs_admin_gate`（30d、SameSite=Lax、非 HttpOnly），仅 `x-rcs-gate` 随请求发送；服务端 TTL/绑定/吊销、`x-rcs-digest` 校验（pbkdf2 回退 sha256 的 pass-the-hash 风险）、角色校验（super_admin vs agent）因无 Go 源码 UNVERIFIED。\n"
    "- **管理功能**：全为 PB 记录 CRUD、配置（`rcs_settings`/`app/webex`）、日志/统计/计数/已读、`data/purge`（批量删除，破坏性但非 RCE）。未见命令执行、任务调度、备份恢复、SQL 控制台、模板编辑。\n"
    "- **上传**：前端白名单仅客户端；服务端实测接受 `.html/.svg/.html.png`（无服务端扩展名/MIME 白名单），文件名随机前缀+basename 防穿越，匿名 `GET /api/files/rcs_uploads/<id>/<file>` 200，非图片强制 `Content-Disposition: attachment` + `nosniff` + CSP，无 PHP/SSI；存储目录与服务端大小限制 UNKNOWN；无服务端执行。\n"
    "- **数据流**：DF-1..DF-7（TX-01、MSG-INJ、TX-02、TX-03、TX-05、gate 流、配置写）终点均为 PB 记录经 React 文本节点渲染；无 `dangerouslySetInnerHTML`/`eval`/`new Function` 业务 sink；Go handler/PB hook/后台任务是否消费这些字段无源码不可证。\n"
    "- **判定**：A 匿名远程 exec 入口 = 未发现；B 已认证远程 exec 入口 = 证据内未发现；C 应用层缺陷到达 Go/PB 执行上下文 = 未证（不排除）；D 最可能阶段 I 入口 = 无新增（唯一 lab 已证 worker 级原语仍是 PoolSlip×Rift，线上配置不命中）；E 关键缺失证据 = Go 网关源码、PB rules/`pb_migrations`、nginx `-T`/Go 进程 unit、主机快照。root 链 0。\n\n"
    "## 3.31 线上运行时身份与 Stage II 提权条件核验（PHASE33-TX-B，2026-12-18 15:54–15:58 UTC，目标零请求）\n\n"
    "完整交付：`phase33_tx_b/REPORT.md`、`runtime_snapshot.json`、`lpe_compatibility_matrix.json`、`root_boundary_decision.md`。\n\n"
    "- **输入**：已读 `phase32b/{collect_host_snapshot.sh, REPORT.md, runtime_snapshot.json, root_boundary_matrix.md}` 与 `phase10_tx/ROOT_CHAIN_GAP_ANALYSIS_20261218.md`；工作区/`.workbuddy/`/VPS `/root` 核查仍无主机只读快照（`phase33b/` 属 bbr 专线，未引用）。\n"
    "- **12 项核验字段**（os-release/uname、getenforce、nginx master/worker context、启动管理器、polkit/sudo/PackageKit/kernel/glibc、`httpd_tmp_exec`、worker UID/GID/caps/NoNewPrivs/Seccomp/容器、PackageKit 服务与 D-Bus 策略）全部 UNKNOWN；未伪造 snapshot，未把 UNKNOWN 当默认安全。\n"
    "- **兼容矩阵**：PwnKit（polkit < `0.112-26.el7_9.1` + `unconfined_t` → lab 完全 root；`httpd_t`+`tmp_exec=off` 阻断、`on` 受限 root）；PackageKit CVE-2026-41651（`1.0.2–1.3.4`，修复 `1.3.5`，回补另核；已装 + D-Bus 可激活 + `unconfined_t` → lab euid 0；`httpd_t` D-Bus 拒）；sudo CVE-2021-3156（修复分界 `1.8.23-10.el7_9.1`；`httpd_t` 无域转换且已修，`unconfined_t` 未修未测）；kernel 3.10 候选与 glibc 写原语仅在 lab 同值下关闭。\n"
    "- **判定**：A worker 域 UNKNOWN；B SELinux 状态 UNKNOWN；C PackageKit 存在/版本 UNKNOWN；D 两候选均未确认适用；E 若 Stage II 有候选，Stage I 必须提供 **worker 进程/域内代码执行**（应用层数据访问/admin gate 不满足）。若实测 `httpd_t`+Enforcing 不再复跑已否证路径；若 Stage I 仅应用层数据访问，PwnKit/PackageKit 无入口。root 链仍 0。\n"
)


def upd_readme(s):
    if "PHASE33-TX-A" in s:
        return s
    lines = s.splitlines(keepends=True)
    idx = None
    for i, ln in enumerate(lines):
        if i > 300 and ln.startswith("## 21. "):
            idx = i
            break
    if idx is None:
        raise SystemExit("README anchor not found")
    j = idx
    while j > 0 and lines[j - 1].strip() == "":
        j -= 1
    lines.insert(j, readme_bullets)
    return "".join(lines)


def upd_handover(s):
    if "PHASE33A-01" in s:
        return s
    lines = s.splitlines(keepends=True)
    idx = None
    for i, ln in enumerate(lines):
        if ln.startswith("| PHASE32B-01 |"):
            idx = i
            break
    if idx is None:
        raise SystemExit("HANDOVER anchor not found")
    lines.insert(idx + 1, handover_rows)
    return "".join(lines)


def upd_memory(s):
    if "PHASE33-TX-A" in s:
        return s
    return s + memory_block


def upd_tx_report(s):
    if "## 3.30 " in s:
        return s
    return s + tx_report_add


rw(os.path.join(REC, "README.md"), upd_readme)
rw(os.path.join(REC, "HANDOVER.md"), upd_handover)
rw(os.path.join(ROOT, ".workbuddy", "memory", "2026-12-17.md"), upd_memory)
rw(os.path.join(REC, "phase10_tx", "REPORT.md"), upd_tx_report)
