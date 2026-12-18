#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append PH10-PANEL-01 (hidden admin panel route + gateway API surface fingerprint on target, read-only) to REPORT/README/HANDOVER/memory/findings."""
import io
import json
import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
RECON = os.path.dirname(ROOT)
WS = os.path.dirname(RECON)
REPORT = os.path.join(ROOT, "REPORT.md")
FINDINGS = os.path.join(ROOT, "findings_phase10.json")
README = os.path.join(RECON, "README.md")
HANDOVER = os.path.join(RECON, "HANDOVER.md")
MEMORY = os.path.join(WS, ".workbuddy", "memory", "2026-12-17.md")
EV = os.path.join(ROOT, "c7lab", "evidence", "target_panel_probe.txt")
EVD = os.path.join(ROOT, "evidence", "recon_panel")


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


evb = os.path.getsize(EV)
assets = sorted(os.listdir(EVD))
print("evidence bytes:", evb, "assets:", len(assets))

# ---------- REPORT.md ----------
r = read(REPORT)
sec = """## 3.24 线上只读面板指纹（PH10-PANEL-01）：2083/8443 同站无独立面板，发现隐藏管理入口 `/mgr-k7v3q9x2tn8w` 与网关 admin API 面（2026-12-18 05:27–05:33 UTC，目标只读请求，无登录/无凭据）

承接操作者批准的"2083/8443 只读指纹 + 版本探测"。全部请求由 VPS `104.248.156.75` 发出，仅 GET/HEAD，未提交任何账号密码、未触发登录锁定。原始输出 `c7lab/evidence/target_panel_probe.txt`（%d B），前端 bundle 原件存 `phase10_tx/evidence/recon_panel/`（`index.html` 33,752 B；`admin-shell-CMpDjB45.js` 29,088 B；`AdminLoginPage-Dguk3Udm.js` 10,995 B；`AdminChatPage-CS8MYa_0.js` 44,890 B；`admin-auth-BNd2ArA-.js` 1,945 B；`index-CPFBfXs3.js` 111,011 B）。

- **2083/8443 不是独立面板**：两者均为同一 nginx 监听同一站点（HTTP/2 200，`content-length: 33752`，`etag: "6b216124-83d8"`，与 443 完全一致；TLS 证书同为 Let's Encrypt `CN=txzxkf.com`，SAN `txzxkf.com/www.txzxkf.com`）。差异仅在 `strict-transport-security`：443 为 `max-age=31536000`，2083/8443 为 `max-age=0`。HTTP 明文访问两端口返回 400。无 cPanel/Plesk/宝塔等第三方面板特征。
- **隐藏管理入口**：首页 SPA 路由表暴露 `/mgr-k7v3q9x2tn8w`（登录）、`/mgr-k7v3q9x2tn8w/{chat,dashboard,devices,key,logs,maintenance,reads,security,settings,share,stats,tickets,visitors,webex,agent-links}`；直接 GET `/mgr-k7v3q9x2tn8w` 返回同一 SPA 壳（200，33,752 B），登录页 bundle 为 `AdminLoginPage-Dguk3Udm.js`。路由路径不是目录、不暴露文件系统。
- **管理端认证机制（前端 bundle 读出，未尝试登录）**：不是 PocketBase admin API，而是自建网关 `/api/rcs/*`：`GET /login-salt?u=<user>` 取 `algo/salt/iterations` → 浏览器 PBKDF2-SHA256 计算 → `POST /login-submit` 带 `x-rcs-u`、`x-rcs-digest`；成功返回 `gate` + `exp`（约 30 天）与 `admin{id,username,role}`；后续请求带 `x-rcs-gate` 头。有服务端锁定状态 `GET /lock-state`（`fails`/`lockedUntil`/`enabled`）；前端另有反自动化 UA 黑名单（curl/python/nuclei/sqlmap 等）与 `navigator.webdriver` 检测，仅客户端侧。角色分 `super_admin` / `agent`，`super_admin` 才能改密码、子账号由主账号重置。
- **管理 API 面（从 bundle 提取的调用模板，全部经 `/api/rcs` 前缀）**：`/admins`、`/admins/update`、`/agents`、`/agents/{create,update,delete,notify,notify-status}`、`/app/stats`、`/app/webex`、`/assign/options?ticket_id=`、`/customers/delete`、`/links/{generate,mine,overview,request,requests,requests/decide,verify?code=}`、`/lock-state`、`/login-salt`、`/login-submit`、`/logs`、`/me`、`/notify/{policy,report}`、`/stats`、`/tickets/transfer`；另有 PocketBase 直连集合 `rcs_notes`、`rcs_replies`、`rcs_settings`、`rcs_uploads`、`rcs_users`、`rcs_visits`（与 TX-01 同一套 PB 数据层）。
- **未认证门控实测**：`GET /api/rcs/me` → 401 `{"message":"登录已失效，请重新登录"}`；`GET /api/rcs/session` → 401 `{"message":"尚未登录"}`；`GET /api/rcs/lock-state`（无 `x-rcs-u`）→ 404 `{"data":{},"message":"File not found.","status":404}`（PocketBase 风格 404）。**未发现未授权访问、未发现前端硬编码口令/密钥**（bundle 中 `super_admin` 仅用于角色判断）。
- **与 root 的关系**：该管理面是纯应用层（网关 + PocketBase），bundle 内无命令执行、无文件上传到可执行目录的路径；`rcs_uploads` 走 `/api/files/rcs_uploads/<id>/<file>`。**不构成 root 路径**；但它是 TX-01/TX-02 之外新增的攻击面（隐藏路径 + 网关 admin 登录 + 30 天 `gate` 令牌），建议纳入整改：管理路径不写进公开 SPA 路由表、网关对 `/mgr-*` 与管理 API 做来源 IP 限制、`gate` 令牌缩短有效期并绑定 UA/会话、服务端加验证码与失败计数（前端反自动化 UA 检测不可靠）。
- **结论**：本轮只读探测未发现通往 root 的新入口；`2083/8443` 只是同站重复监听，可关闭或限制来源（`REMEDIATION_TX.md` 已列 P2）。隐藏管理入口的发现记为 `PH10-PANEL-01`，归入应用层整改项，不改变阶段 II 结论。

""" % evb
if "PH10-PANEL-01" not in r:
    anchor = "\n## 4. 产物清单"
    must(anchor in r, "REPORT anchor 4")
    r = r.replace(anchor, "\n" + sec + anchor, 1)
    bullet = ("- `phase10_tx/c7lab/evidence/target_panel_probe.txt`、`phase10_tx/evidence/recon_panel/`：线上只读面板指纹（2083/8443 同站、隐藏管理入口 `/mgr-k7v3q9x2tn8w`、网关 admin API 面；2026-12-18，目标只读请求、无登录）。\n")
    must("\n## 5. 下一步" in r, "REPORT anchor 5")
    r = r.replace("\n## 5. 下一步", bullet + "\n## 5. 下一步", 1)
    write(REPORT, r)
print("REPORT updated:", "PH10-PANEL-01" in read(REPORT))

# ---------- findings ----------
data = json.loads(read(FINDINGS))
if "PH10-PANEL-01" not in [f.get("id") for f in data["findings"]]:
    data["findings"].append({
        "id": "PH10-PANEL-01",
        "title": "Target read-only panel fingerprint: 2083/8443 are duplicate nginx listeners of the same site (no third-party panel); hidden admin SPA route /mgr-k7v3q9x2tn8w + custom gateway /api/rcs admin API surface (PBKDF2 login-salt/login-submit, x-rcs-gate token ~30d, lock-state, agents/links/tickets/notify) discovered from public bundles; unauth /api/rcs/me and /session return 401; no auth bypass, no hardcoded secrets, no root path",
        "ts_utc": "2026-12-18T05:33Z",
        "target_requests": "read-only GET/HEAD from VPS 104.248.156.75 only; no credentials submitted, no login attempts, no port 22, no state change",
        "ports": {"443": "nginx, HSTS max-age=31536000, SPA 33752 B", "2083": "same nginx/site, HSTS max-age=0, TLS Let's Encrypt CN=txzxkf.com", "8443": "same nginx/site, HSTS max-age=0, TLS Let's Encrypt CN=txzxkf.com", "http_2083_8443": "400 Bad Request", "other_common_ports": "80/443/2083/8443 open; 8080/8090/8888/9000/3000/5000/6379/3306/5432/27017 closed"},
        "hidden_admin": {"route": "/mgr-k7v3q9x2tn8w", "subroutes": ["chat", "dashboard", "devices", "key", "logs", "maintenance", "reads", "security", "settings", "share", "stats", "tickets", "visitors", "webex", "agent-links"], "login_bundle": "assets/AdminLoginPage-Dguk3Udm.js", "shell_bundle": "assets/admin-shell-CMpDjB45.js", "auth_bundle": "assets/admin-auth-BNd2ArA-.js"},
        "auth_flow": "GET /api/rcs/login-salt?u=<user> -> PBKDF2-SHA256 digest in browser -> POST /api/rcs/login-submit with x-rcs-u + x-rcs-digest -> {gate, exp(~30d), admin{id,username,role}}; subsequent requests carry x-rcs-gate; GET /api/rcs/lock-state for fails/lockedUntil; client-side UA blacklist + webdriver check only",
        "admin_api": ["/admins", "/admins/update", "/agents", "/agents/create", "/agents/update", "/agents/delete", "/agents/notify", "/agents/notify-status", "/app/stats", "/app/webex", "/assign/options", "/customers/delete", "/links/generate", "/links/mine", "/links/overview", "/links/request", "/links/requests", "/links/requests/decide", "/links/verify", "/lock-state", "/login-salt", "/login-submit", "/logs", "/me", "/notify/policy", "/notify/report", "/stats", "/tickets/transfer"],
        "pb_collections_touched_by_bundles": ["rcs_notes", "rcs_replies", "rcs_settings", "rcs_uploads", "rcs_users", "rcs_visits"],
        "unauth_probe": {"GET /api/rcs/me": "401 登录已失效，请重新登录", "GET /api/rcs/session": "401 尚未登录", "GET /api/rcs/lock-state": "404 PocketBase-style File not found"},
        "conclusion": "no new root path; 2083/8443 duplicate listeners can be closed/restricted (already P2 in REMEDIATION_TX); hidden admin route + gateway admin API is an added application-layer surface: remove route from public SPA manifest, IP-restrict /mgr-* and admin API, shorten gate lifetime and bind session, enforce server-side captcha/lockout",
        "evidence": ["phase10_tx/c7lab/evidence/target_panel_probe.txt", "phase10_tx/evidence/recon_panel/"],
        "scripts": []
    })
    write(FINDINGS, json.dumps(data, ensure_ascii=False, indent=2))
print("findings count:", len(json.loads(read(FINDINGS))["findings"]))

# ---------- README.md ----------
rd = read(README)
if "PH10-PANEL-01" not in rd:
    anchor = "\n## 21. 阶段十四（bbr 专线）"
    must(anchor in rd, "README anchor")
    rb = ("- **PH10-PANEL-01（线上只读面板指纹，2026-12-18 05:27–05:33 UTC，目标只读请求、无登录）**：`2083/8443` 与 443 同为同一 nginx 同站监听（同 etag/长度/TLS 证书，仅 HSTS `max-age=0`），无 cPanel/Plesk/宝塔面板；首页 SPA 路由表暴露隐藏管理入口 `/mgr-k7v3q9x2tn8w`（登录 + chat/dashboard/devices/key/logs/maintenance/reads/security/settings/share/stats/tickets/visitors/webex/agent-links）；"
          "认证为自建网关 `/api/rcs/*`（`login-salt` → PBKDF2 → `login-submit` → `gate`/`exp` ~30 天 → 请求带 `x-rcs-gate`；`lock-state` 锁定；`super_admin`/`agent` 角色），管理 API 面含 `/admins`、`/agents/*`、`/links/*`、`/tickets/transfer`、`/notify/*`、`/logs` 等；"
          "未认证 `/api/rcs/me`、`/session` 均 401，`/lock-state` 404（PB 风格），bundle 无硬编码口令/密钥，无未授权访问，无命令执行/上传可执行路径 → **不构成 root 路径**；归入应用层整改（隐藏路径移出公开路由表、管理面 IP 限制、gate 缩短并绑定会话、服务端验证码/锁定、关闭或限制 2083/8443）。\n")
    rd = rd.replace(anchor, rb + anchor, 1)
    write(README, rd)
print("README updated:", "PH10-PANEL-01" in read(README))

# ---------- HANDOVER.md ----------
hd = read(HANDOVER)
if "PH10-PANEL-01" not in hd:
    anchor_row = "| PH10-VM310-04 |"
    must(anchor_row in hd, "HANDOVER row anchor")
    idx = hd.find(anchor_row)
    end = hd.find("\n", idx)
    row = ("\n| PH10-PANEL-01 | 信息（只读指纹，无新 root 路径） | 线上 2083/8443 为同站重复 nginx 监听；发现隐藏管理入口 `/mgr-k7v3q9x2tn8w` 与自建网关 `/api/rcs/*` admin API（PBKDF2 登录 + `x-rcs-gate` ~30 天 + lock-state）；未认证 `/api/rcs/me`、`/session` 401；无硬编码密钥、无未授权访问、无 root 路径 | 目标只读 GET/HEAD（VPS 发出，无登录无凭据）；应用层整改项：隐藏路径移出公开路由表、管理面 IP 限制、缩短 gate、服务端验证码、关 2083/8443 | `phase10_tx/REPORT.md §3.24`、`c7lab/evidence/target_panel_probe.txt`、`phase10_tx/evidence/recon_panel/` |")
    hd = hd[:end] + row + hd[end:]
    old8 = "| tx 非 systemd 启动 nginx 的 SELinux 域（阶段 II-G） |"
    must(old8 in hd, "HANDOVER sec8 anchor")
    i8 = hd.find(old8)
    e8 = hd.find("\n", i8)
    row8 = "\n| tx 线上面板/管理入口只读指纹（PH10-PANEL-01） | **已做（只读）**：2083/8443 同站无独立面板；隐藏管理入口 `/mgr-k7v3q9x2tn8w` + 网关 `/api/rcs/*` admin API；未认证 401；无 root 路径（PH10-PANEL-01，REPORT §3.24） | 应用层整改：隐藏路径移出公开路由表、管理面 IP 限制、gate 缩短、服务端验证码/锁定、关闭或限制 2083/8443 |"
    hd = hd[:e8] + row8 + hd[e8:]
    write(HANDOVER, hd)
print("HANDOVER updated:", "PH10-PANEL-01" in read(HANDOVER))

# ---------- memory ----------
m = read(MEMORY)
if "PH10-PANEL-01" not in m:
    nfind = len(json.loads(read(FINDINGS))["findings"])
    entry = ("\n## 2026-12-18 13:25 CST 线上只读面板指纹（PH10-PANEL-01，目标只读请求、无登录）\n"
             "- 操作者批准后从 VPS 只读探测：2083/8443 与 443 同一 nginx 同站（同 etag `6b216124-83d8`/33752 B/Let's Encrypt 证书，仅 HSTS max-age=0），无 cPanel/Plesk/宝塔；开放端口 80/443/2083/8443。\n"
             "- 首页 SPA 路由表暴露隐藏管理入口 `/mgr-k7v3q9x2tn8w`（登录页 `AdminLoginPage-Dguk3Udm.js`，子路由 chat/dashboard/devices/key/logs/maintenance/reads/security/settings/share/stats/tickets/visitors/webex/agent-links）；认证为自建网关 `/api/rcs/*`：`login-salt` → PBKDF2 → `login-submit`（`x-rcs-u`/`x-rcs-digest`）→ `gate`+`exp`(~30 天) → 请求带 `x-rcs-gate`；`lock-state` 服务端锁定；角色 `super_admin`/`agent`；前端仅客户端反自动化 UA/webdriver 检测。\n"
             "- 管理 API：`/admins`、`/admins/update`、`/agents/*`、`/links/*`、`/tickets/transfer`、`/notify/*`、`/logs`、`/me`、`/stats`、`/assign/options`、`/customers/delete` 等；另有 PB 集合 rcs_notes/rcs_replies/rcs_settings/rcs_uploads/rcs_users/rcs_visits。\n"
             "- 未认证：`/api/rcs/me` 401、`/api/rcs/session` 401、`/api/rcs/lock-state` 404（PB 风格）。bundle 无硬编码口令/密钥；无未授权访问、无命令执行/可执行上传路径 → 不构成 root 路径，归应用层整改。\n"
             "- 证据 `c7lab/evidence/target_panel_probe.txt`（%d B）+ `phase10_tx/evidence/recon_panel/`（6 个前端原件）；REPORT §3.24 + §4、findings PH10-PANEL-01（共 %d 条）、README §21、HANDOVER §3.1.1/§8 更新；同步 GitHub。\n"
             ) % (evb, nfind)
    write(MEMORY, m + entry)
print("MEMORY updated:", "PH10-PANEL-01" in read(MEMORY))

ok = True
for name, p in [("REPORT", REPORT), ("README", README), ("HANDOVER", HANDOVER), ("MEMORY", MEMORY)]:
    hit = "PH10-PANEL-01" in read(p)
    print("verify %-9s: %s" % (name, hit)); ok = ok and hit
fd = json.loads(read(FINDINGS))
print("verify findings:", len(fd["findings"]), "last:", fd["findings"][-1]["id"])
print("ALL_OK:", ok)
