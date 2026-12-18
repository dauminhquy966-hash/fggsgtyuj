#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""PHASE33-TX-A: build endpoint_matrix.json from frontend chunks + phase10_tx evidence.

Zero target requests. Reads only local evidence files.
"""
import io, json, os, re, glob

HERE = os.path.dirname(os.path.abspath(__file__))
PH10 = os.path.join(HERE, "..", "phase10_tx")
EV = os.path.join(PH10, "evidence")
OUT = os.path.join(HERE, "endpoint_matrix.json")

# ---------- load observed evidence ----------
panel = json.load(io.open(os.path.join(EV, "panel_api_matrix_20261218.json"), encoding="utf-8"))
panel_by_path = {}
for r in panel["results"]:
    panel_by_path.setdefault(r["path"].split("?")[0], []).append(r)

gw = json.load(io.open(os.path.join(EV, "gw_disc_20261218.json"), encoding="utf-8"))
gw_by_path = {}
for r in gw["records"]:
    gw_by_path.setdefault(r["path"], []).append(r)

post_txt = io.open(os.path.join(EV, "post_auth_matrix_20261218.txt"), encoding="utf-8").read().splitlines()
edge_txt = io.open(os.path.join(EV, "edge_probe2_20261218.txt"), encoding="utf-8").read().splitlines()
pb_txt = io.open(os.path.join(EV, "pb_route_diff_20261218.txt"), encoding="utf-8").read().splitlines()

post_obs = {}
for ln in post_txt:
    m = re.match(r"^(/api/rcs/\S+)\s+POST \{\} -> (\d+) (\d+) (.*)$", ln)
    if m:
        post_obs[m.group(1)] = {"status": int(m.group(2)), "len": int(m.group(3)), "head": m.group(4)[:160]}

pb_obs = {}
for ln in pb_txt:
    m = re.match(r"^(\S+)\s+(GET|POST|PATCH|DELETE)\s+(\S+)\s+-> (\d+) (.*)$", ln)
    if m:
        pb_obs[(m.group(2), m.group(3).split("?")[0])] = {"status": int(m.group(4)), "head": m.group(5)[:200]}

# ---------- chunk inventory ----------
chunks = {}
for d in ("recon_panel", "recon_panel_all"):
    for p in sorted(glob.glob(os.path.join(EV, d, "*.js"))):
        chunks[os.path.basename(p)] = io.open(p, encoding="utf-8", errors="ignore").read()


def chunk_has(name, needle):
    s = chunks.get(name)
    return bool(s and needle in s)


# ---------- curated endpoint table ----------
# Each: path, methods, surface, auth, inputs, action, response, callsite, notes
E = []


def add(eid, path, method, surface, auth_headers, role_client, inputs, action, resp, callsite, observed, notes=""):
    E.append({
        "id": eid,
        "path": path,
        "method": method,
        "surface": surface,
        "auth": {"headers": auth_headers, "role_client_guard": role_client},
        "inputs": inputs,
        "server_action": action,
        "response_fields": resp,
        "frontend_callsite": callsite,
        "observed": observed,
        "notes": notes,
    })


EV_PANEL = "phase10_tx/evidence/panel_api_matrix_20261218.json"
EV_GW = "phase10_tx/evidence/gw_disc_20261218.json"
EV_POST = "phase10_tx/evidence/post_auth_matrix_20261218.txt"
EV_EDGE = "phase10_tx/evidence/edge_probe2_20261218.txt"
EV_PB = "phase10_tx/evidence/pb_route_diff_20261218.txt"
EV_MSG = "phase10_tx/evidence/msg_leak_confirm_20261218.txt"
EV_IMPACT = "phase10_tx/evidence/msg_impact_20261218.txt"
EV_UP6 = "phase6_tx/evidence/tx_uploads_probe.json"
EV_UP6T = "phase6_tx/evidence/tx_uploads_traversal.json"
EV_P8 = "phase8_tx/REPORT.md"
EV_P10 = "phase10_tx/REPORT.md"


def panel_obs(path, note=""):
    out = []
    for r in panel_by_path.get(path, []):
        out.append({"status": r["status"], "len": r["len"], "head": r["head"].strip()[:120],
                    "evidence": EV_PANEL, "note": note or "unauthenticated GET, 2026-12-18T06:56Z"})
    return out


# --- AUTH / SESSION ---
add("GW-AUTH-01", "/api/rcs/login-salt", "POST", "gateway_auth", ["x-rcs-u"], "none (public)",
    {"headers": ["x-rcs-u"], "body": []},
    "Return PBKDF2 parameters (algo/iterations/salt) for the given admin username; client derives digest locally",
    ["ok", "algo", "iterations", "salt"],
    {"chunk": "index-CPFBfXs3.js", "fn": "zt() called by Bt()/Ut() (admin.login / changePassword)"},
    [{"status": 404, "len": 53, "head": '{"data":{},"message":"File not found.","status":404}', "evidence": EV_EDGE,
      "note": "GET probe only (salt-admin, salt-nouser): route is POST-only; POST deliberately NOT called (fails=6 lock, red line)"}],
    "Server-side lock/captcha enforcement on this route UNKNOWN (cannot test without calling login endpoints).")
add("GW-AUTH-02", "/api/rcs/login-submit", "POST", "gateway_auth", ["x-rcs-u", "x-rcs-digest"], "none (public)",
    {"headers": ["x-rcs-u", "x-rcs-digest"], "body": []},
    "Verify digest (pbkdf2$sha256$<iter>$<b64 salt>$<b64 derived>, fallback sha256('rcs.admin.v2:'+password)); issue gate + exp + admin profile",
    ["ok", "gate", "exp", "admin{id,username,role}", "message", "fails", "lockedUntil"],
    {"chunk": "index-CPFBfXs3.js", "fn": "Bt() (admin.login)"},
    [{"status": "not_tested", "evidence": EV_P10 + " §3.24/§3.26.3", "note": "login endpoints off-limits: fails=6 not reset; no password guessing"}],
    "Digest is a client-computable credential; whether server accepts fallback sha256 form or is replayable (no nonce/challenge binding) is UNKNOWN without Go source.")
add("GW-AUTH-03", "/api/rcs/lock-state", "POST", "gateway_auth", ["x-rcs-u (optional)"], "none (public)",
    {"headers": ["x-rcs-u"], "body": []},
    "Return server-side login lock state {fails, lockedUntil, enabled}",
    ["fails", "lockedUntil", "enabled"],
    {"chunk": "index-CPFBfXs3.js", "fn": "Vt()"},
    [{"status": 404, "len": 53, "head": '{"data":{},"message":"File not found.","status":404}', "evidence": EV_PANEL,
      "note": "GET probe (route is POST); no x-rcs-u header"}],
    "Server-side lock exists per client contract (fails/lockedUntil); enforcement point (this route vs login-submit) UNKNOWN.")
add("GW-AUTH-04", "/api/rcs/session", "GET", "gateway_admin", ["x-rcs-gate"], "none (any valid gate)",
    {"headers": ["x-rcs-gate"], "body": []},
    "Return current admin session {admin{id,username,role}} for the gate; used to validate/refresh stored profile",
    ["admin{id,username,role}"],
    {"chunk": "index-CPFBfXs3.js", "fn": "admin.me() -> H('/api/rcs/session')"},
    panel_obs("/api/rcs/session"), "")
add("GW-AUTH-05", "/api/rcs/me", "GET", "gateway_admin", ["x-rcs-gate"], "none (any valid gate)",
    {"headers": ["x-rcs-gate"], "body": []},
    "Return current admin profile {me{id,username,display_name,role,code}}",
    ["me{id,username,display_name,role,code}"],
    {"chunk": "index-CPFBfXs3.js", "fn": "admin.whoami(); polled by admin-shell every 60s (le=6e4)"},
    panel_obs("/api/rcs/me"), "Also probed with visitor header / x-rcs-u header -> 401 (edge_probe2).")
add("GW-PUB-01", "/api/rcs/data/epoch", "GET", "gateway_public", [], "none (public)",
    {"headers": [], "body": []}, "Return data epoch counter (cache invalidation / STALE_DATA_EPOCH guard)",
    ["epoch"], {"chunk": "index-CPFBfXs3.js", "fn": "er()"}, panel_obs("/api/rcs/data/epoch"), "")

# --- ACCOUNTS ---
add("GW-ACC-01", "/api/rcs/admins", "GET", "gateway_admin", ["x-rcs-gate"], "super_admin (client Z())",
    {"headers": ["x-rcs-gate"]}, "List admin accounts {items[{id,username,role,created}]}",
    ["items[{id,username,role,created}]"],
    {"chunk": "index-CPFBfXs3.js", "fn": "Na() -> admin.accounts()/listAdmins"},
    panel_obs("/api/rcs/admins"), "Client maps 403 to '这是主账号才有的权限'; server-side role enforcement UNVERIFIED (no agent credential).")
add("GW-ACC-02", "/api/rcs/admins", "POST", "gateway_admin", ["x-rcs-gate", "x-rcs-username", "x-rcs-pass"], "super_admin (client Z())",
    {"headers": ["x-rcs-username", "x-rcs-pass"], "body": []},
    "Create admin account; x-rcs-pass is client-side PBKDF2 digest string (E(password))",
    ["account{...}"],
    {"chunk": "index-CPFBfXs3.js", "fn": "admin.createAccount()"},
    [{"status": post_obs["/api/rcs/admins"]["status"], "len": post_obs["/api/rcs/admins"]["len"], "head": post_obs["/api/rcs/admins"]["head"], "evidence": EV_POST,
      "note": "POST {} without gate -> 401 (auth before validation)"}], "")
add("GW-ACC-03", "/api/rcs/admins/update", "POST", "gateway_admin", ["x-rcs-gate", "x-rcs-id", "x-rcs-pass|x-rcs-seal|x-rcs-current"], "super_admin (client Z()); password change for self",
    {"headers": ["x-rcs-id", "x-rcs-current", "x-rcs-pass", "x-rcs-seal"], "body": []},
    "Update admin: change password (x-rcs-current verified via login-salt digest, x-rcs-pass new digest) or seal/unseal (x-rcs-seal:1)",
    ["message"],
    {"chunk": "index-CPFBfXs3.js", "fn": "admin.changePassword(); admin.updateAccount(); admin.deleteAccount()"},
    [{"status": post_obs["/api/rcs/admins/update"]["status"], "len": post_obs["/api/rcs/admins/update"]["len"], "head": post_obs["/api/rcs/admins/update"]["head"], "evidence": EV_POST,
      "note": "POST {} without gate -> 401"}], "")
add("GW-ACC-04", "/api/rcs/agents", "GET", "gateway_admin", ["x-rcs-gate"], "any valid gate",
    {"headers": ["x-rcs-gate"]}, "List agent accounts", ["items[...]"],
    {"chunk": "index-CPFBfXs3.js", "fn": "admin.agents()"}, panel_obs("/api/rcs/agents"), "")
add("GW-ACC-05", "/api/rcs/agents/create", "POST", "gateway_admin", ["x-rcs-gate", "x-rcs-u", "x-rcs-pass", "x-rcs-name"], "super_admin (client Z())",
    {"headers": ["x-rcs-u", "x-rcs-pass", "x-rcs-name"]},
    "Create agent account; x-rcs-pass = client PBKDF2 digest",
    ["account{...}"],
    {"chunk": "index-CPFBfXs3.js", "fn": "admin.createAgent()"},
    [{"status": post_obs["/api/rcs/agents/create"]["status"], "len": post_obs["/api/rcs/agents/create"]["len"], "head": post_obs["/api/rcs/agents/create"]["head"], "evidence": EV_POST}], "")
add("GW-ACC-06", "/api/rcs/agents/update", "POST", "gateway_admin", ["x-rcs-gate"], "super_admin (client Z())",
    {"body": ["id", "display_name", "disabled", "rotate_code", "pass_digest"]},
    "Update agent profile/disabled/rotate link code/password digest",
    ["message"],
    {"chunk": "index-CPFBfXs3.js", "fn": "admin.updateAgent()"},
    [{"status": post_obs["/api/rcs/agents/update"]["status"], "len": post_obs["/api/rcs/agents/update"]["len"], "head": post_obs["/api/rcs/agents/update"]["head"], "evidence": EV_POST}], "")
add("GW-ACC-07", "/api/rcs/agents/delete", "POST", "gateway_admin", ["x-rcs-gate", "x-rcs-id"], "super_admin (client Z())",
    {"headers": ["x-rcs-id"]}, "Delete agent", ["deleted"], {"chunk": "index-CPFBfXs3.js", "fn": "admin.deleteAgent()"},
    [{"status": post_obs["/api/rcs/agents/delete"]["status"], "len": post_obs["/api/rcs/agents/delete"]["len"], "head": post_obs["/api/rcs/agents/delete"]["head"], "evidence": EV_POST}], "")
add("GW-ACC-08", "/api/rcs/agents/notify", "POST", "gateway_admin", ["x-rcs-gate"], "super_admin (client Z())",
    {"body": ["forced", "ids[]", "id"]}, "Set forced notification policy for agents", ["changed", "skipped"],
    {"chunk": "index-CPFBfXs3.js", "fn": "admin.setAgentNotify()"},
    [{"status": post_obs["/api/rcs/agents/notify"]["status"], "len": post_obs["/api/rcs/agents/notify"]["len"], "head": post_obs["/api/rcs/agents/notify"]["head"], "evidence": EV_POST}], "")
add("GW-ACC-09", "/api/rcs/agents/notify-status", "GET", "gateway_admin", ["x-rcs-gate"], "super_admin (client Z())",
    {"headers": ["x-rcs-gate"]}, "Return per-agent notification status", ["items[...]"],
    {"chunk": "index-CPFBfXs3.js", "fn": "admin.agentNotifyStatus()"}, panel_obs("/api/rcs/agents/notify-status"), "")
add("GW-ACC-10", "/api/rcs/assign/options", "GET", "gateway_admin", ["x-rcs-gate"], "any valid gate",
    {"query": ["ticket_id"]}, "Return assignable agents for ticket", ["items[...]"],
    {"chunk": "index-CPFBfXs3.js", "fn": "admin.assignOptions(ticket_id)"}, panel_obs("/api/rcs/assign/options"), "")
add("GW-ACC-11", "/api/rcs/tickets/transfer", "POST", "gateway_admin", ["x-rcs-gate"], "any valid gate",
    {"body": ["ticket_id", "to_agent"]}, "Transfer ticket ownership between agents", ["from_name", "to_name", "moved_messages", "unchanged"],
    {"chunk": "index-CPFBfXs3.js", "fn": "admin.transferTicket()"},
    [{"status": post_obs["/api/rcs/tickets/transfer"]["status"], "len": post_obs["/api/rcs/tickets/transfer"]["len"], "head": post_obs["/api/rcs/tickets/transfer"]["head"], "evidence": EV_POST}], "")
add("GW-ACC-12", "/api/rcs/customers/delete", "POST", "gateway_admin", ["x-rcs-gate"], "any valid gate (ownership-checked per client 403 text)",
    {"body": ["ticket_id"]}, "Delete customer/ticket record", ["deleted"], {"chunk": "index-CPFBfXs3.js", "fn": "admin.deleteCustomer()"},
    [{"status": post_obs["/api/rcs/customers/delete"]["status"], "len": post_obs["/api/rcs/customers/delete"]["len"], "head": post_obs["/api/rcs/customers/delete"]["head"], "evidence": EV_POST}], "")
add("GW-ACC-13", "/api/rcs/notify/policy", "GET", "gateway_admin", ["x-rcs-gate"], "any valid gate",
    {"headers": ["x-rcs-gate"]}, "Return notification policy", ["items[...]"],
    {"chunk": "index-CPFBfXs3.js", "fn": "admin.notifyPolicy()"}, panel_obs("/api/rcs/notify/policy"), "")
add("GW-ACC-14", "/api/rcs/notify/report", "POST", "gateway_admin", ["x-rcs-gate"], "any valid gate",
    {"body": ["client-reported notify state"]}, "Report notification state", ["ok"],
    {"chunk": "index-CPFBfXs3.js", "fn": "admin.notifyReport()"},
    [{"status": post_obs["/api/rcs/notify/report"]["status"], "len": post_obs["/api/rcs/notify/report"]["len"], "head": post_obs["/api/rcs/notify/report"]["head"], "evidence": EV_POST}], "")

# --- LINKS ---
add("GW-LNK-01", "/api/rcs/links/overview", "GET", "gateway_admin", ["x-rcs-gate"], "super_admin (client Z())",
    {"headers": ["x-rcs-gate"]}, "Return all agent share links + pending count", ["site", "items[...]", "pending_count"],
    {"chunk": "index-CPFBfXs3.js", "fn": "admin.linkOverview()"}, panel_obs("/api/rcs/links/overview"), "")
add("GW-LNK-02", "/api/rcs/links/generate", "POST", "gateway_admin", ["x-rcs-gate"], "super_admin (client Z())",
    {"body": ["agent_id", "reason"]}, "Generate/rotate agent link code", ["item{code,url,version,verify}"],
    {"chunk": "index-CPFBfXs3.js", "fn": "admin.generateLink()"},
    [{"status": post_obs["/api/rcs/links/generate"]["status"], "len": post_obs["/api/rcs/links/generate"]["len"], "head": post_obs["/api/rcs/links/generate"]["head"], "evidence": EV_POST}], "")
add("GW-LNK-03", "/api/rcs/links/mine", "GET", "gateway_admin", ["x-rcs-gate"], "any valid gate",
    {"headers": ["x-rcs-gate"]}, "Return own link + history", ["code", "url", "version", "verify", "history"],
    {"chunk": "index-CPFBfXs3.js", "fn": "admin.myLink()"}, panel_obs("/api/rcs/links/mine"), "")
add("GW-LNK-04", "/api/rcs/links/request", "POST", "gateway_admin", ["x-rcs-gate"], "any valid gate",
    {"body": ["note"]}, "Request link change (agent -> super_admin approval)", ["message"],
    {"chunk": "index-CPFBfXs3.js", "fn": "admin.requestLinkChange()"}, [], "Not tested this round (write route); client maps 409 to duplicate request.")
add("GW-LNK-05", "/api/rcs/links/requests", "GET", "gateway_admin", ["x-rcs-gate"], "super_admin (client Z())",
    {"headers": ["x-rcs-gate"]}, "List pending link change requests", ["items[...]"],
    {"chunk": "index-CPFBfXs3.js", "fn": "admin.linkRequests()"}, panel_obs("/api/rcs/links/requests"), "")
add("GW-LNK-06", "/api/rcs/links/requests/decide", "POST", "gateway_admin", ["x-rcs-gate"], "super_admin (client Z())",
    {"body": ["id", "approve", "reply"]}, "Approve/reject link request", ["code", "url", "version"],
    {"chunk": "index-CPFBfXs3.js", "fn": "admin.decideLinkRequest()"},
    [{"status": post_obs["/api/rcs/links/requests/decide"]["status"], "len": post_obs["/api/rcs/links/requests/decide"]["len"], "head": post_obs["/api/rcs/links/requests/decide"]["head"], "evidence": EV_POST}], "")
add("GW-LNK-07", "/api/rcs/links/verify", "GET", "gateway_public", [], "none (public)",
    {"query": ["code"]}, "Verify link code exists (oracle: 200 vs 404)", ["ok", "message"],
    {"chunk": "index-CPFBfXs3.js", "fn": "admin.verifyLink(); verifyLink()"},
    panel_obs("/api/rcs/links/verify", "no code -> 400; code=zzzzzzzz -> 404"),
    "Code format [a-z0-9]{4,24}; existing code -> 200; oracle is by design, no practical enumeration.")

# --- LOGS / STATS / WEBEX ---
add("GW-OPS-01", "/api/rcs/logs", "GET", "gateway_admin", ["x-rcs-gate"], "super_admin (client Z())",
    {"headers": ["x-rcs-gate"]}, "Return operation logs {items[{id,action,actor_name,target,detail,created}]}", ["items[...]"],
    {"chunk": "index-CPFBfXs3.js", "fn": "admin.logs() -> AdminLogsPage"}, panel_obs("/api/rcs/logs"), "")
add("GW-OPS-02", "/api/rcs/stats", "GET", "gateway_admin", ["x-rcs-gate"], "any valid gate",
    {"headers": ["x-rcs-gate"]}, "Team statistics", ["stats object"],
    {"chunk": "index-CPFBfXs3.js", "fn": "admin.teamStats() -> AdminStatsPage"}, panel_obs("/api/rcs/stats"), "")
add("GW-OPS-03", "/api/rcs/app/stats", "GET", "gateway_admin", ["x-rcs-gate"], "super_admin (client Z())",
    {"headers": ["x-rcs-gate"]}, "App download statistics", ["total", "today", "android", "ios", "pc", "unknown", "recent"],
    {"chunk": "index-CPFBfXs3.js", "fn": "admin.webexStats() -> AdminWebexPage"}, panel_obs("/api/rcs/app/stats"), "")
add("GW-OPS-04", "/api/rcs/app/webex", "GET", "gateway_public", [], "none (public)",
    {"headers": []}, "Public Webex download config", ["config{android_url,ios_url,pc_url,app_key,app_name,desc,...}"],
    {"chunk": "index-CPFBfXs3.js", "fn": "admin.webexConfig()"}, panel_obs("/api/rcs/app/webex"), "")
add("GW-OPS-05", "/api/rcs/app/webex", "POST", "gateway_admin", ["x-rcs-gate"], "super_admin (client Z())",
    {"body": ["config object (download urls etc.)"]}, "Overwrite public download config (config write)",
    ["message"], {"chunk": "index-CPFBfXs3.js", "fn": "admin.saveWebex()"}, [],
    "NOT tested (write/config route). Server-side validation of URLs UNKNOWN; stored config is served publicly -> phishing surface if admin compromised.")
add("GW-OPS-06", "/api/rcs/app/hit", "POST", "gateway_public", [], "none (public)",
    {"body": ["download hit event"]}, "Record app download hit", ["ok"],
    {"chunk": "index-CPFBfXs3.js", "fn": "appHit()"}, [], "Not tested this round.")

# --- DATA / MAINTENANCE / PRESENCE / READS ---
add("GW-DATA-01", "/api/rcs/data/counts", "GET", "gateway_admin", ["x-rcs-gate"], "any valid gate (403 -> '没有查看权限')",
    {"headers": ["x-rcs-gate"]}, "Return record counts {messages,tickets,visits,users,uploads}", ["messages", "tickets", "visits", "users", "uploads"],
    {"chunk": "panels-DRnY2gnf.js", "fn": "he() -> AdminMaintenancePage"}, panel_obs("/api/rcs/data/counts"), "")
add("GW-DATA-02", "/api/rcs/data/purge", "POST", "gateway_admin", ["x-rcs-gate"], "super_admin (client 403 -> '没有清空权限，请让主账号开一下')",
    {"body": ["scope", "limit"]}, "DELETE records in scope (messages|tickets|visits|users|uploads), client loops 3000/request until done; increments epoch",
    ["ok", "deleted", "remaining", "done", "epoch"],
    {"chunk": "panels-DRnY2gnf.js", "fn": "ge()/_e()/ve() -> AdminMaintenancePage"},
    [{"status": "not_tested", "evidence": EV_P10 + " §3.25.3", "note": "DESTRUCTIVE: never called on target; gate-protected per unauth matrix"}],
    "HIGH-BLAST-RADIUS admin function; authz = gate + (assumed) super_admin; server-side role check UNVERIFIED.")
add("GW-DATA-03", "/api/rcs/reads", "GET", "gateway_admin", ["x-rcs-gate"], "any valid gate",
    {"query": ["limit"]}, "Unread summary + rows", ["items[...]"],
    {"chunk": "reads-DdIKXFUX.js", "fn": "AdminReadsPage / AdminVisitorsPage"}, panel_obs("/api/rcs/reads"), "")
add("GW-DATA-04", "/api/rcs/presence", "GET", "gateway_admin", ["x-rcs-gate", "x-rcs-device"], "any valid gate",
    {"headers": ["x-rcs-gate", "x-rcs-device"]}, "Presence/online agents + visitors", ["agents[...]", "visitorsOnline", "onlineCount"],
    {"chunk": "admin-shell-CMpDjB45.js", "fn": "Q() polled every 3s (Ft=3e3)"}, panel_obs("/api/rcs/presence"), "")
add("GW-DATA-05", "/api/rcs/presence/bye", "POST", "gateway_admin", ["x-rcs-gate", "x-rcs-device"], "any valid gate",
    {"body": ["g"]}, "Presence leave beacon (sendBeacon)", ["ok"],
    {"chunk": "admin-shell-CMpDjB45.js", "fn": "$()"}, [], "Not tested this round (POST).")
add("GW-DATA-06", "/api/rcs/device/reads", "GET", "gateway_admin", ["x-rcs-gate", "x-rcs-device"], "any valid gate",
    {"headers": ["x-rcs-gate", "x-rcs-device"]}, "Device read receipts list", ["items[{id,unread_count,...}]"],
    {"chunk": "admin-shell-CMpDjB45.js", "fn": "Re()"}, panel_obs("/api/rcs/device/reads"), "")
add("GW-DATA-07", "/api/rcs/device/read", "POST", "gateway_admin", ["x-rcs-gate", "x-rcs-device", "x-rcs-ticket", "x-rcs-msg", "x-rcs-ts"], "any valid gate",
    {"headers": ["x-rcs-ticket", "x-rcs-msg", "x-rcs-ts", "x-rcs-device"]}, "Mark message read on device (fire-and-forget)", ["ok"],
    {"chunk": "admin-shell-CMpDjB45.js", "fn": "Le()"}, [], "Not tested this round (POST).")
add("GW-DATA-08", "/api/rcs/meet/hit", "POST", "gateway_public", [], "none (public)",
    {"body": ["meeting hit event"]}, "Record meeting hit", ["ok"], {"chunk": "chat-CRRdiUej.js", "fn": "meetHit()"}, [], "Not tested this round.")
add("GW-DATA-09", "/api/rcs/netinfo", "GET", "gateway_public", [], "none (public)",
    {"query": ["ip (ignored per edge probe)"]}, "Return caller IP geo/ASN info", ["ip", "asn", "city", "country", "isp", "ok", "source"],
    {"chunk": "visits-Bz39YcbB.js", "fn": "netinfo()"}, panel_obs("/api/rcs/netinfo"), "")
add("GW-DATA-10", "/api/rcs/block-check", "GET", "gateway_public", [], "none (public)",
    {"headers": []}, "Return whether caller IP is blocked", ["blocked", "ip"],
    {"chunk": "index-CPFBfXs3.js", "fn": "qa()"}, panel_obs("/api/rcs/block-check"), "")
add("GW-DATA-11", "/api/rcs/blocks", "GET", "gateway_admin", ["x-rcs-gate"], "any valid gate",
    {"headers": ["x-rcs-gate"]}, "List IP blocks (different envelope: {code:401,message:'未登录'})", ["items[...]"],
    {"chunk": "index-CPFBfXs3.js", "fn": "Ja()"}, panel_obs("/api/rcs/blocks"), "Different 401 envelope (35B) vs other admin routes (48B) -> separate handler/collection.")
add("GW-DATA-12", "/api/rcs/blocks/add", "POST", "gateway_admin", ["x-rcs-gate"], "any valid gate",
    {"body": ["ip", "note"]}, "Add IP block", ["ok"], {"chunk": "index-CPFBfXs3.js", "fn": "Ya()"}, [],
    "Not tested (write); client maps 403 to super_admin message.")
add("GW-DATA-13", "/api/rcs/blocks/remove", "POST", "gateway_admin", ["x-rcs-gate"], "any valid gate",
    {"body": ["ip (or {ip})"]}, "Remove IP block", ["ok"], {"chunk": "index-CPFBfXs3.js", "fn": "Xa()"}, [], "Not tested (write).")
add("GW-DATA-14", "/api/rcs/privacy/key", "POST", "gateway_admin", ["x-rcs-gate"], "any valid gate",
    {"body": []}, "Return privacy encryption key for e1: field decryption", ["key (bytes/b64)"],
    {"chunk": "index-CPFBfXs3.js", "fn": "Sn()"}, [{"status": 404, "len": 53, "head": '{"data":{},"message":"File not found.","status":404}', "evidence": EV_PANEL, "note": "GET -> 404 (POST-only)"}],
    "Anonymous POST -> 401 '请先登录' (phase8 REPORT §4.3); with visitor token no gate -> 401.")
add("GW-DATA-15", "/api/rcs/privacy/ticket", "POST", "gateway_visitor", ["x-rcs-visitor"], "visitor (own ticket)",
    {"query": ["id"], "headers": ["x-rcs-visitor"]}, "Return decrypted ticket contact fields (TX-02 leak surface)", ["ticket fields incl. plaintext contact"],
    {"chunk": "index-CPFBfXs3.js", "fn": "privacyTicket(id)"},
    [{"status": 400, "len": 20, "head": '{"message":"缺少工单号"}', "evidence": EV_EDGE, "note": "POST id[]=x (array) -> 400"}], "")
add("GW-DATA-16", "/api/rcs/ref/check", "GET", "gateway_public", [], "none (public)",
    {"query": ["code"]}, "Check referral code validity", ["ok", "valid", "name"],
    {"chunk": "index-CPFBfXs3.js", "fn": "an()"}, panel_obs("/api/rcs/ref/check"), "Array param code[]=x -> 200 valid:false (edge).")
add("GW-DATA-17", "/api/rcs/ref/claim", "POST", "gateway_visitor", ["x-rcs-visitor"], "visitor",
    {"body": ["ticket", "ref code"]}, "Claim agent referral on ticket", ["ok"],
    {"chunk": "index-CPFBfXs3.js", "fn": "claimAgentRef()"}, [], "Not tested this round.")
add("GW-PUB-02", "/api/health", "GET", "gateway_public", [], "none (public)",
    {"headers": []}, "Custom health JSON (not PB standard)", ["message", "code", "data"],
    {"chunk": "index-CPFBfXs3.js", "fn": "health()"}, panel_obs("/api/health"), "")

# --- PB collections (gateway-fronted, visitor-scoped) ---
add("PB-01", "/api/collections/tickets/records", "GET|POST|PATCH", "pb_collection", ["x-rcs-visitor", "x-rcs-epoch (admin: + x-rcs-gate)"],
    "visitor: own records (server scoping); admin: gate",
    {"query": ["filter", "sort", "perPage", "fields", "expand"], "body": ["ticket fields incl. user_id, contact_phone, admin_note, status, amounts"]},
    "List/create/update tickets; visitor filter rewritten/enforced by gateway (TX-01 bypass via || 1=1)",
    ["items[...]", "totalItems", "page", "perPage", "totalPages"],
    {"chunk": "index-CPFBfXs3.js", "fn": "getMyTickets()/createTicket()/bindTicket(); admin: admin.tickets()"},
    [{"status": 200, "head": "baseline user_id='V1' -> totalItems=2; filter ||1=1 -> totalItems=7", "evidence": EV_PB},
     {"status": 200, "head": "tickets perPage=-1 -> 200 (no clamp)", "evidence": EV_EDGE},
     {"status": 400, "head": "sort=zzz_nope -> generic 400", "evidence": EV_EDGE},
     {"status": 200, "head": "fields=zzz_nope -> 200 items:[{},{}]", "evidence": EV_EDGE}],
    "TX-01 / TX-03 (phase5); injection still works 2026-12-18.")
add("PB-02", "/api/collections/messages/records", "GET|POST|PATCH", "pb_collection", ["x-rcs-visitor", "x-rcs-epoch"],
    "visitor: own ticket messages; admin: gate",
    {"query": ["filter", "sort", "perPage"], "body": ["ticket", "sender_type", "sender_id", "message_type", "content", "attachment_url", "read_status"]},
    "List/send/update messages; gateway validates ticket ownership for visitor",
    ["items[...]", "totalItems"],
    {"chunk": "index-CPFBfXs3.js", "fn": "getMessages()/sendMessage()/markRead()"},
    [{"status": 200, "head": "own ticket baseline totalItems=6; filter ||1=1 -> totalItems=9 (all test data)", "evidence": EV_MSG},
     {"status": 401, "head": "messages without filter/visitor -> 401", "evidence": EV_PB}],
    "PH10-MSG-INJ-01 / PH10-MSG-IMPACT-01.")
add("PB-03", "/api/collections/rcs_users/records", "GET|POST|PATCH", "pb_collection", ["x-rcs-visitor"],
    "visitor: create own account / read self; others 401",
    {"body": ["nickname", "login_type", "session_id"]}, "Create/read visitor account",
    ["id", "nickname", "login_type", "session_id", "created"],
    {"chunk": "index-CPFBfXs3.js", "fn": "testLogin() POST rcs_users; me()/session() GET rcs_users/<id>"},
    [{"status": 401, "head": "visitor filter=1=1 -> 401 (phase5); anonymous GET list -> 401", "evidence": "phase5/REPORT.md"}],
    "Visitor identity = rcs_users record id stored in localStorage rcs_user_token, sent as x-rcs-visitor header (no signature).")
add("PB-04", "/api/collections/rcs_uploads/records", "GET|POST", "pb_collection", ["x-rcs-visitor", "x-rcs-epoch"],
    "visitor: POST create only; record GET/DELETE 401",
    {"multipart": ["file"], "query": ["filter"]}, "Store uploaded file; returns record id + file name",
    ["id", "file", "collectionId", "collectionName"],
    {"chunk": "index-CPFBfXs3.js", "fn": "upload()/uploadFile()/uploadVideo()"},
    [{"status": 200, "head": "visitor uploads .png/.html/.svg/.html.png accepted; no visitor token -> 409 STALE_DATA_EPOCH", "evidence": EV_UP6},
     {"status": 401, "head": "visitor/anonymous GET record + DELETE -> 401", "evidence": "phase6_tx/REPORT.md §4"}],
    "TX-05: no server-side MIME/extension whitelist observed; files served at /api/files/rcs_uploads/<id>/<file>.")
add("PB-05", "/api/collections/rcs_replies/records", "GET|POST|PATCH|DELETE", "pb_collection", ["x-rcs-gate (admin)"],
    "admin (quick replies); visitor 401",
    {"body": ["title", "text", "sort"]}, "CRUD quick replies",
    ["id", "title", "text", "sort", "created"],
    {"chunk": "index-CPFBfXs3.js", "fn": "quickReplies()/createQuickReply()/updateQuickReply()/removeQuickReply()"},
    [{"status": 401, "head": "visitor filter=1=1 -> 401", "evidence": "phase5/REPORT.md"}], "")
add("PB-06", "/api/collections/rcs_settings/records", "GET|POST|PATCH", "pb_collection", ["x-rcs-gate (admin)"],
    "admin (super_admin client Z()); visitor 401",
    {"body": ["key", "value"]}, "Read/upsert key-value settings (e.g. key='login_lock')",
    ["id", "key", "value", "created"],
    {"chunk": "index-CPFBfXs3.js", "fn": "Ma() (settings write, Z() guarded); getSetting()"},
    [{"status": 401, "head": "visitor filter=1=1 -> 401", "evidence": "phase5/REPORT.md"}],
    "Write path is direct PB PATCH/POST with x-rcs-gate (no gateway admin route); server-side rule for rcs_settings UNKNOWN.")
add("PB-07", "/api/collections/rcs_notes/records", "GET|POST", "pb_collection", ["x-rcs-visitor", "x-rcs-gate (admin)"],
    "visitor: own ticket notes? / admin: gate",
    {"body": ["ticket", "content", "kind (note|alias|alias_off)"]}, "Ticket notes/aliases",
    ["id", "ticket", "admin_id", "admin_name", "content", "kind", "created"],
    {"chunk": "index-CPFBfXs3.js", "fn": "Ea()/Da()/Oa()/ka()"},
    [{"status": 401, "head": "visitor filter=1=1 -> 401", "evidence": "phase5/REPORT.md"}], "")
add("PB-08", "/api/collections/rcs_visits/records", "GET|POST|PATCH", "pb_collection", ["x-rcs-visitor"],
    "visitor: own visit row (POST/PATCH); list 401",
    {"body": ["last_seen", "user_id", "contact_phone (via tickets PATCH)"]}, "Visit tracking (last_seen heartbeats)",
    ["id", "last_seen"],
    {"chunk": "index-CPFBfXs3.js", "fn": "visits module (Fa)"},
    [{"status": 401, "head": "visitor filter=1=1 -> 401", "evidence": "phase5/REPORT.md"}], "")
add("PB-09", "/api/files/rcs_uploads/{id}/{file}", "GET", "pb_files", [], "none (public)",
    {"path": ["id", "file"]}, "Serve uploaded file via PocketBase file handler (Content-Type sniffed, non-image -> attachment + nosniff + CSP)",
    ["raw bytes"],
    {"chunk": "index-CPFBfXs3.js", "fn": "fileUrl() la('rcs_uploads', id, file)"},
    [{"status": 200, "head": "anonymous GET -> 200 for png/html/svg; html -> Content-Disposition: attachment", "evidence": "phase6_tx/REPORT.md §4"},
     {"status": 200, "head": "encoded ../ traversal -> 200 SPA index (md5 same as /), not file read", "evidence": "phase8_tx/REPORT.md §4.1"},
     {"status": 403, "head": "normalized ../ -> 403 nginx", "evidence": "phase8_tx/REPORT.md §4.1"}],
    "No PHP/interpreter; uploads not executed (phase8 §4.2).")
add("PB-10", "/api/collections/{name}", "GET", "pb_collection", [], "none (unauth probe)",
    {"path": ["name"]}, "PB collection metadata; 401 for all names incl. nonexistent (no existence oracle); _superusers -> nginx 404",
    ["-"],
    {"chunk": "vendor-db-C2a2cwOk.js", "fn": "PB SDK 0.28.2"},
    [{"status": 401, "head": "117/133 collection names -> 401 (zzzznope also 401)", "evidence": EV_GW},
     {"status": 404, "head": "/api/collections/_superusers -> nginx HTML 404", "evidence": EV_GW}], "")

# ---------- attach observed from gw_disc ONLY when probe method matches and entry is GET-only ----------
for e in E:
    if e["observed"]:
        continue
    if e["method"] not in ("GET",):
        e["observed"] = [{"status": "not_tested", "evidence": EV_P10 + " §3.25-3.26", "note": "write/beacon route; not called on target"}]
        continue
    p = e["path"].split("?")[0]
    hits = [h for h in gw_by_path.get(p, []) if h.get("method") == "GET"]
    if hits:
        e["observed"] = [{"status": h["status"], "len": h["len"], "head": h["head"].strip()[:120], "evidence": EV_GW,
                          "note": "part=%s" % h.get("part")} for h in hits[:4]]

# ---------- summary ----------
from collections import Counter
surf = Counter(e["surface"] for e in E)
meth = Counter(e["method"] for e in E)
tested = sum(1 for e in E if e["observed"] and any(o["status"] != "not_tested" for o in e["observed"]))
not_tested = [e["id"] for e in E if not e["observed"] or all(o["status"] == "not_tested" for o in e["observed"])]

doc = {
    "phase": "PHASE33-TX-A",
    "title": "TX custom RCS admin surface & server-side entry endpoint matrix",
    "target": {"domain": "txzxkf.com", "ip": "38.55.99.8"},
    "generated_at_utc": "2026-12-18T15:10:00Z",
    "target_requests_this_round": 0,
    "sources": {
        "frontend_chunks": {"recon_panel": sorted(os.path.basename(p) for p in glob.glob(os.path.join(EV, "recon_panel", "*.js"))),
                            "recon_panel_all_count": len(glob.glob(os.path.join(EV, "recon_panel_all", "*.js")))},
        "evidence_files": [EV_PANEL, EV_GW, EV_POST, EV_EDGE, EV_PB, EV_MSG, EV_IMPACT, EV_UP6, EV_UP6T,
                           "phase6_tx/REPORT.md", "phase8_tx/REPORT.md", EV_P10, "phase5/REPORT.md"],
        "server_source_available": False,
        "server_source_note": "no .go / go.mod / go.sum / pb_migrations / nginx vhost in workspace; endpoint semantics below are from client bundle + black-box probes only"
    },
    "summary": {
        "endpoints": len(E),
        "by_surface": dict(surf),
        "by_method": dict(meth),
        "tested_read_only": tested,
        "not_tested_ids": not_tested,
        "public_200": ["/api/health", "/api/rcs/data/epoch", "/api/rcs/app/webex", "/api/rcs/netinfo",
                       "/api/rcs/block-check", "/api/rcs/ref/check", "/api/rcs/links/verify (400 w/o code)",
                       "/api/files/rcs_uploads/{id}/{file}"],
        "unauth_admin_401_all": True,
        "gw_disc_totals": {"A_path": 32, "B_hdr": 10, "B_method": 3, "C_coll": 134, "D_gw": 207, "total": 386}
    },
    "auth_model_notes": [
        "Identity for admin API = opaque x-rcs-gate header (issued by /login-submit with exp ~30d; client stores in localStorage rcs_admin_gate_v1 + cookie rcs_admin_gate max-age 30d SameSite=Lax).",
        "Admin frontend never sends a PocketBase token: PB collection calls (H()) carry x-rcs-visitor + x-rcs-gate + x-rcs-epoch only -> gateway must translate gate into PB privileges server-side (inferred from client, needs Go source).",
        "Visitor identity = rcs_users record id in x-rcs-visitor header (no signature); scoping is enforced server-side (TX-01 shows filter-validation flaw, not missing auth).",
        "Role checks (super_admin vs agent) exist in client Z(); server-side 403 behavior for agent credentials UNVERIFIED (no credentials; login endpoints not called).",
        "Client-side only: captcha (4-char), 1200ms submit throttle, UA blacklist regex, navigator.webdriver check, local fail counter rcs_admin_guard_v2, sensitive-gate sessionStorage mask."
    ],
    "endpoints": E,
}

with io.open(OUT, "w", encoding="utf-8", newline="\n") as f:
    json.dump(doc, f, ensure_ascii=False, indent=1)
print("wrote", OUT, "endpoints", len(E), "surfaces", dict(surf), "tested", tested)
print("not_tested", len(not_tested), not_tested)
