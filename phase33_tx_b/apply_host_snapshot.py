#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""PHASE33-TX-B: turn collector output into KNOWN values + A-E decision.

Usage:
  python apply_host_snapshot.py <host_snapshot.txt> [--label TARGET|LAB_VM310_NOT_TARGET]
                                [--out-dir DIR] [--update-target]

Input: output of phase32b/collect_host_snapshot.sh (read-only, 9 sections).
Output: snapshot_parsed.json, decision_result.json, decision_result.md in --out-dir.
With --update-target (only when --label TARGET) it also fills phase33_tx_b/runtime_snapshot.json
items/derived and flips snapshot.status to PROVIDED.
Nothing is inferred from SSH banners, nginx versions, ports, certificates or app responses:
every value comes from a literal line of the snapshot.
"""
import argparse
import hashlib
import io
import json
import os
import re
import sys
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
UNKNOWN = "UNKNOWN"


def read_text(path):
    with io.open(path, "r", encoding="utf-8", errors="replace") as f:
        return f.read().replace("\r\n", "\n")


def split_sections(text):
    # some commands print without a trailing newline (e.g. cat /sys/fs/selinux/booleans/...)
    # so a section header may appear mid-line; normalise it to its own line first.
    text = re.sub(r"--- \[(\d+)\] (\S+)", r"\n--- [\1] \2\n", text)
    secs = {}
    cur = None
    buf = []
    for ln in text.split("\n"):
        m = re.match(r"^--- \[(\d+)\] (\S+)\s*$", ln)
        if m:
            if cur is not None:
                secs[cur] = buf
            cur = int(m.group(1))
            buf = []
            continue
        if ln.startswith("=== PHASE32B_SNAPSHOT_END"):
            if cur is not None:
                secs[cur] = buf
            cur = None
            buf = []
            continue
        if cur is not None:
            buf.append(ln)
    if cur is not None:
        secs[cur] = buf
    return secs


def first(sec, pred, default=UNKNOWN):
    for ln in sec:
        if pred(ln):
            return ln.strip()
    return default


def parse_snapshot(text):
    secs = split_sections(text)
    out = {"sections_found": sorted(secs.keys()), "unknowns": []}

    # [1] os release + uname
    s1 = secs.get(1, [])
    pretty = first(s1, lambda l: l.startswith("PRETTY_NAME="), "")
    rel_line = first(s1, lambda l: re.search(r"release \d+\.\d+", l) is not None, "")
    os_release = rel_line if rel_line else (pretty.split("=", 1)[1].strip('"') if pretty else UNKNOWN)
    uname = first(s1, lambda l: l.startswith("Linux "), UNKNOWN)
    krel = uname.split()[2] if uname != UNKNOWN and len(uname.split()) >= 3 else UNKNOWN
    arch = uname.split()[-2] if uname != UNKNOWN and len(uname.split()) >= 3 else UNKNOWN
    out["1_os_release_and_uname"] = {"os_release": os_release, "uname": uname, "kernel_release": krel, "arch": arch}

    # [2] selinux
    s2 = secs.get(2, [])
    ge = first(s2, lambda l: l.strip() in ("Enforcing", "Permissive", "Disabled"), UNKNOWN)
    sysfs = UNKNOWN
    for ln in s2:
        m = re.search(r"([012])SELinux status:", ln)
        if m:
            sysfs = {"1": "Enforcing", "0": "Permissive"}.get(m.group(1), UNKNOWN)
            break
    cur_mode = first(s2, lambda l: l.startswith("Current mode:"), "")
    if cur_mode:
        cur_mode = cur_mode.split(":", 1)[1].strip().capitalize()
    out["2_selinux_state"] = {"getenforce": ge, "sysfs_enforce": sysfs, "sestatus_current_mode": cur_mode or UNKNOWN}

    # [3] nginx context
    s3 = secs.get(3, [])
    master = None
    workers = []
    ctx_by_pid = {}
    for ln in s3:
        m = re.match(r"^\s*(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+nginx\s+(.*)$", ln)
        if m and ("nginx: master process" in m.group(6) or "nginx: worker process" in m.group(6)):
            rec = {"pid": int(m.group(1)), "ppid": int(m.group(2)), "user": m.group(3), "group": m.group(4), "label": m.group(5)}
            if "master process" in m.group(6):
                master = rec
            else:
                workers.append(rec)
        m2 = re.match(r"^pid=(\d+) comm=nginx ctx=(\S+)", ln)
        if m2:
            ctx_by_pid[int(m2.group(1))] = m2.group(2)
    parent = {}
    m3 = re.search(r"master_ppid=(\d+) comm=(\S+) ctx=(\S+)", "\n".join(s3))
    if m3:
        parent = {"pid": int(m3.group(1)), "comm": m3.group(2), "context": m3.group(3)}
    master_ctx = ctx_by_pid.get(master["pid"], master["label"]) if master else UNKNOWN
    worker_ctxs = [ctx_by_pid.get(w["pid"], w["label"]) for w in workers]
    out["3_nginx_selinux_context"] = {
        "master": master or UNKNOWN,
        "master_context": master_ctx,
        "workers": workers,
        "worker_contexts": worker_ctxs,
        "master_parent": parent or UNKNOWN,
    }

    # [4] launch management
    s4 = secs.get(4, [])
    s4t = "\n".join(s4)
    def grab(key):
        m = re.search(r"^%s=(.*)$" % re.escape(key), s4t, re.M)
        return m.group(1).strip() if m else UNKNOWN
    exec_m = re.search(r"^ExecStart=\{ path=([^ ;]+)", s4t, re.M)
    pm2_present = False
    if "(pm2)" in s4t:
        pm2_block = s4t.split("(pm2)", 1)[1].split("(panels)", 1)[0]
        pm2_present = ("command not found" not in pm2_block) and bool(pm2_block.strip())
    panels = []
    if "(panels)" in s4t:
        pb = s4t.split("(panels)", 1)[1].split("--- [", 1)[0]
        panels = [l.strip() for l in pb.split("\n") if l.strip().startswith("/")]
    rc_launch = False
    if "(rc.local)" in s4t:
        rb = s4t.split("(rc.local)", 1)[1].split("(cron)", 1)[0]
        for l in rb.split("\n"):
            ls = l.strip()
            if ls and not ls.startswith("#") and "nginx" in ls and "rc.d/rc.local" not in ls:
                rc_launch = True
    out["4_nginx_launch_management"] = {
        "fragment_path": grab("FragmentPath"),
        "unit_file_state": grab("UnitFileState"),
        "active_state": grab("ActiveState"),
        "type": grab("Type"),
        "main_pid": grab("MainPID"),
        "exec_start": exec_m.group(1) if exec_m else UNKNOWN,
        "pm2_present": pm2_present,
        "panel_paths": panels,
        "rc_local_nginx_launch": rc_launch,
    }

    # [5] versions
    s5 = secs.get(5, [])
    pkgs = {}
    for ln in s5:
        if "|" in ln and ln.count("|") == 3:
            n, v, r, a = ln.strip().split("|")
            pkgs[n] = {"version": v, "release": r, "arch": a, "evr": "%s-%s.%s" % (v, r, a)}
    pkexec_line = first(s5, lambda l: l.startswith("-") and "/pkexec" in l, "")
    pkexec_setuid = None
    if pkexec_line:
        perm = pkexec_line.split()[0]
        pkexec_setuid = len(perm) >= 4 and perm[3] in ("s", "S")
    def intline(prefix):
        for ln in s5:
            if ln.startswith(prefix):
                try:
                    return int(ln.split("=", 1)[1].strip())
                except Exception:
                    return UNKNOWN
        return UNKNOWN
    out["5_component_versions"] = {
        "packages": pkgs,
        "polkit": pkgs.get("polkit", {}).get("evr", UNKNOWN),
        "sudo": pkgs.get("sudo", {}).get("evr", UNKNOWN),
        "packagekit": pkgs.get("PackageKit", {}).get("evr", UNKNOWN),
        "kernel": pkgs.get("kernel", {}).get("evr", UNKNOWN),
        "glibc": pkgs.get("glibc", {}).get("evr", UNKNOWN),
        "nginx": pkgs.get("nginx", {}).get("evr", UNKNOWN),
        "openssl": pkgs.get("openssl", {}).get("evr", UNKNOWN),
        "pkexec_setuid": pkexec_setuid,
        "sudo_changelog_cve_2021_3156_entries": intline("sudo_changelog_CVE-2021-3156_entries="),
        "packagekit_changelog_cve_2026_41651_entries": intline("packagekit_changelog_CVE-2026-41651_entries="),
    }

    # [6] httpd_tmp_exec
    s6 = secs.get(6, [])
    tmp_exec = UNKNOWN
    for ln in s6:
        m = re.search(r"httpd_tmp_exec\s*(?:-->\s*)?(on|off)\b", ln)
        if m:
            tmp_exec = m.group(1)
            break
    out["6_httpd_tmp_exec"] = {"getsebool": tmp_exec}

    # [7] worker uid/gid/caps
    s7 = secs.get(7, [])
    blocks = {}
    cur = None
    for ln in s7:
        m = re.match(r"^== pid (\d+)", ln)
        if m:
            cur = int(m.group(1))
            blocks[cur] = {}
            continue
        if cur is None:
            continue
        if ":" in ln and not ln.startswith("cgroup=") and not ln.startswith("ns="):
            k, v = ln.split(":", 1)
            if k in ("Name", "Uid", "Gid", "Groups", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs", "Seccomp"):
                blocks[cur][k] = v.strip()
        if ln.startswith("cgroup="):
            blocks[cur]["cgroup"] = ln.split("=", 1)[1].strip()
        if ln.startswith("ns="):
            blocks[cur]["ns"] = ln.split("=", 1)[1].strip()
    worker_pids = [w["pid"] for w in workers]
    wblocks = [blocks[p] for p in worker_pids if p in blocks]
    conf_user = UNKNOWN
    for ln in s7:
        m = re.match(r"^\d+:user\s+([^;]+);", ln)
        if m:
            conf_user = m.group(1).strip()
    virt = first(s7, lambda l: l.startswith("systemd_detect_virt="), "systemd_detect_virt=" + UNKNOWN).split("=", 1)[1]
    pid1_cg = first(s7, lambda l: l.startswith("pid1_cgroup="), "")
    in_container = UNKNOWN
    if wblocks:
        ns = wblocks[0].get("ns", "")
        cg = wblocks[0].get("cgroup", "")
        # container heuristic: worker namespace differs from pid1 namespace or cgroup has docker/kubepods/lxc
        in_container = bool(re.search(r"docker|kubepods|lxc|containerd", cg)) or ("pid:[" in ns and "pid:[" in (blocks.get(1, {}).get("ns", "")) and blocks.get(1, {}).get("ns") != ns)
    def wval(k):
        return wblocks[0].get(k, UNKNOWN) if wblocks else UNKNOWN
    out["7_worker_uid_gid_capabilities"] = {
        "worker_pids": worker_pids,
        "worker_uid_gid": ("%s / %s" % (wval("Uid"), wval("Gid"))) if wblocks else UNKNOWN,
        "worker_uid": wval("Uid"),
        "worker_gid": wval("Gid"),
        "worker_groups": wval("Groups"),
        "worker_cap_inh": wval("CapInh"),
        "worker_cap_prm": wval("CapPrm"),
        "worker_cap_eff": wval("CapEff"),
        "worker_cap_bnd": wval("CapBnd"),
        "worker_cap_amb": wval("CapAmb"),
        "worker_no_new_privs": wval("NoNewPrivs"),
        "worker_seccomp": wval("Seccomp"),
        "worker_cgroup": wval("cgroup"),
        "worker_ns": wval("ns"),
        "nginx_conf_user": conf_user,
        "systemd_detect_virt": virt,
        "pid1_cgroup": pid1_cg,
        "in_container": in_container,
    }

    # [8] packagekit
    s8 = secs.get(8, [])
    pk_rpm = first(s8, lambda l: l.startswith("PackageKit-"), "")
    pk_installed = bool(pk_rpm)
    pk_ver = UNKNOWN
    if pk_rpm:
        m = re.match(r"^PackageKit-([0-9][^-]+)-([^-]+)\.(\S+)$", pk_rpm)
        if m:
            pk_ver = "%s-%s" % (m.group(1), m.group(2))
    tokens = [l.strip() for l in s8 if l.strip() in ("enabled", "disabled", "static", "indirect", "masked", "active", "inactive", "activating", "failed", "unknown")]
    enabled = tokens[0] if len(tokens) > 0 else UNKNOWN
    active = tokens[1] if len(tokens) > 1 else UNKNOWN
    out["8_packagekit_state"] = {
        "installed": pk_installed,
        "rpm": pk_rpm or UNKNOWN,
        "package_version": pk_ver,
        "service_enabled": enabled,
        "service_active": active,
        "daemon_path": "/usr/libexec/packagekitd" if any("/usr/libexec/packagekitd" in l and "No such file" not in l for l in s8) else "ABSENT",
        "dbus_policy_present": any("/etc/dbus-1/system.d/org.freedesktop.PackageKit.conf" in l and "No such file" not in l for l in s8),
        "packagekitd_process": any(re.search(r"packagekitd", l) and "grep" not in l for l in s8),
    }

    # [9] extras
    s9 = secs.get(9, [])
    mods = {}
    for mod in ("algif_aead", "algif_skcipher", "espintcp", "tls", "sctp", "esp4", "esp6"):
        mods[mod] = "present" if any(re.match(r"^%s\s" % mod, l) for l in s9) else "absent"
    kptr = first(s9, lambda l: re.match(r"^[0-9]+$", l.strip()) is not None, UNKNOWN)
    nums = [l.strip() for l in s9 if re.match(r"^[0-9]+$", l.strip())]
    out["9_lab_transfer_extras"] = {
        "uname_r": first(s9, lambda l: l.endswith(".x86_64") and l.startswith("3."), UNKNOWN),
        "modules": mods,
        "kptr_restrict": nums[0] if len(nums) > 0 else UNKNOWN,
        "randomize_va_space": nums[1] if len(nums) > 1 else UNKNOWN,
        "config": [l.strip() for l in s9 if l.startswith("CONFIG_")],
    }
    out.update(parse_extended(secs))
    return out


def _block(sect, name):
    """Return lines under a '(name)' marker up to the next '(marker)' line."""
    if ("(%s)" % name) not in sect:
        return None
    b = sect.split("(%s)" % name, 1)[1]
    b = re.split(r"\n\([^)\n]+\)", b, maxsplit=1)[0]
    return [l.rstrip() for l in b.split("\n") if l.strip()]


def parse_extended(secs):
    ext = {}

    # [10] sctp_state (collector v3)
    s10 = secs.get(10)
    if s10 is not None:
        s10t = "\n".join(s10)
        m = re.search(r"^sctp_module=(.*)$", s10t, re.M)
        loaded = bool(m and m.group(1).strip().startswith("sctp ") and "NOT_LOADED" not in m.group(1))
        eps = _block(s10t, "sctp_eps") or []
        assocs = _block(s10t, "sctp_assocs") or []
        eps_entries = [l for l in eps if re.match(r"^\s*[0-9a-fA-F]{8,}", l)]
        assoc_entries = [l for l in assocs if re.match(r"^\s*[0-9a-fA-F]{8,}", l)]
        sysctls = {}
        for l in s10:
            mm = re.match(r"^net\.sctp\.([a-z0-9_]+) = (.+)$", l.strip())
            if mm:
                sysctls[mm.group(1)] = mm.group(2)
        proto = [l for l in s10 if l.strip().startswith("sctp") and "TCP" not in l and "UDP" not in l and "RAW" not in l]
        ss_lines = _block(s10t, "ss sctp") or []
        ext["10_sctp_state"] = {
            "loaded": loaded,
            "sysfs_module_present": any("/sys/module/sctp" in l and "No such file" not in l for l in s10),
            "proc_net_sctp_present": any("/proc/net/sctp" in l and "No such file" not in l for l in s10),
            "endpoints": eps_entries,
            "listeners_present": len(eps_entries) > 0,
            "associations": assoc_entries,
            "associations_present": len(assoc_entries) > 0,
            "protocols_entry": bool(proto),
            "ss_lines": [l for l in ss_lines if l.strip() and "ss not available" not in l],
            "sysctls": sysctls,
            "addip_enable": sysctls.get("addip_enable", UNKNOWN if loaded else "NOT_LOADED"),
            "auth_enable": sysctls.get("auth_enable", UNKNOWN if loaded else "NOT_LOADED"),
            "sysctls_present": bool(sysctls),
        }

    # [11] firewall_proto132
    s11 = secs.get(11)
    if s11 is not None:
        s11t = "\n".join(s11)
        def kv(key):
            mm = re.search(r"^%s=(.*)$" % re.escape(key), s11t, re.M)
            return mm.group(1).strip() if mm else UNKNOWN
        ipt = _block(s11t, "iptables -S") or []
        sctp_lines = [l for l in (_block(s11t, "iptables sctp/proto132 lines") or []) if l.strip() != "none"]
        nft = _block(s11t, "nft list ruleset") or []
        nft_sctp = [l for l in nft if re.search(r"\bsctp\b|protocol[^0-9]*132|\b132\b", l)]
        cfg = [l for l in (_block(s11t, "config files") or []) if l.strip() != "none"]
        ext["11_firewall_proto132"] = {
            "firewalld_active": kv("firewalld_active"),
            "iptables_service": kv("iptables_service"),
            "nftables_service": kv("nftables_service"),
            "iptables_policies": [l for l in ipt if l.startswith("-P ")],
            "iptables_sctp_or_132_rules": sctp_lines,
            "nft_sctp_or_132_rules": nft_sctp,
            "config_hits": cfg,
            "explicit_sctp_rule_present": bool(sctp_lines or nft_sctp or cfg),
        }

    # [12] worker_net_caps
    s12 = secs.get(12)
    if s12 is not None:
        s12t = "\n".join(s12)
        caps = []
        for l in s12:
            mm = re.match(r"^pid=(\d+) cap_eff=(\S+) cap_bnd=(\S+) cap_net_raw_eff=(\d) cap_net_raw_bnd=(\d)", l)
            if mm:
                caps.append({"pid": int(mm.group(1)), "cap_eff": mm.group(2), "cap_bnd": mm.group(3),
                             "cap_net_raw_eff": bool(int(mm.group(4))), "cap_net_raw_bnd": bool(int(mm.group(5)))})
        def sesearch(name):
            b = _block(s12t, name)
            if b is None:
                return {"status": "SECTION_MISSING", "allow_lines": [], "has_create_perm": UNKNOWN}
            txt = "\n".join(b)
            if "command not found" in txt or "not found" in txt:
                return {"status": "TOOL_ABSENT", "allow_lines": [], "has_create_perm": UNKNOWN}
            allow = [l for l in b if "allow " in l]
            has_create = any(re.search(r"\{[^}]*\bcreate\b[^}]*\}", l) or re.search(r"\bcreate\b", l) for l in allow) if allow else False
            status = "NO_ALLOW_RULE_OUTPUT"
            if allow:
                status = "RULE_WITH_CREATE" if has_create else "RULE_NO_CREATE"
            return {"status": status, "allow_lines": allow, "has_create_perm": has_create if allow else False}
        booleans = [l for l in (_block(s12t, "selinux booleans packet/sctp") or []) if l.strip() != "none"]
        packet_lines = [l for l in (_block(s12t, "proc net packet") or []) if l.strip() and not l.strip().startswith("sk ")]
        ext["12_worker_net_caps"] = {
            "workers": caps,
            "any_worker_cap_net_raw_eff": any(c["cap_net_raw_eff"] for c in caps) if caps else UNKNOWN,
            "any_worker_cap_net_raw_bnd": any(c["cap_net_raw_bnd"] for c in caps) if caps else UNKNOWN,
            "selinux_packet_socket": sesearch("sesearch httpd_t packet_socket"),
            "selinux_sctp_socket": sesearch("sesearch httpd_t sctp_socket"),
            "selinux_netlink_socket": sesearch("sesearch httpd_t netlink_socket"),
            "selinux_booleans": booleans,
            "proc_net_packet_entries": len(packet_lines),
            "getcap_exe": first(s12, lambda l: l.startswith("getcap_exe="), "getcap_exe=" + UNKNOWN).split("=", 1)[1],
            "getpcaps_master": first(s12, lambda l: l.startswith("getpcaps_master="), "getpcaps_master=" + UNKNOWN).split("=", 1)[1],
        }

    # [13] userns_limits
    s13 = secs.get(13)
    if s13 is not None:
        sysctls = {}
        for l in s13:
            mm = re.match(r"^([a-z0-9_.]+) = (.+)$", l.strip())
            if mm:
                sysctls[mm.group(1)] = mm.group(2)
        nums = [l.strip() for l in s13 if re.match(r"^\d+$", l.strip())]
        ext["13_userns_limits"] = {
            "sysctls": sysctls,
            "max_user_namespaces": sysctls.get("user.max_user_namespaces", nums[0] if nums else UNKNOWN),
            "unprivileged_userns_clone": sysctls.get("kernel.unprivileged_userns_clone", UNKNOWN),
            "max_pid_namespaces": sysctls.get("user.max_pid_namespaces", UNKNOWN),
            "max_net_namespaces": sysctls.get("user.max_net_namespaces", UNKNOWN),
            "dmesg_restrict": sysctls.get("kernel.dmesg_restrict", UNKNOWN),
            "kptr_restrict": sysctls.get("kernel.kptr_restrict", UNKNOWN),
            "perf_event_paranoid": sysctls.get("kernel.perf_event_paranoid", UNKNOWN),
            "yama_ptrace_scope": sysctls.get("kernel.yama.ptrace_scope", UNKNOWN),
            "sysctl_conf_override": [l for l in s13 if "max_user_namespaces" in l and l.strip().startswith("/")],
        }

    # [14] running_nginx_binary
    s14 = secs.get(14)
    if s14 is not None:
        s14t = "\n".join(s14)
        def grab(prefix):
            mm = re.search(r"^%s=(.*)$" % re.escape(prefix), s14t, re.M)
            return mm.group(1).strip() if mm else UNKNOWN
        exe_link = grab("exe_link")
        sha = grab("sha256")
        sha_hex = sha.split()[0] if re.match(r"^[0-9a-f]{64}", sha) else UNKNOWN
        usr_sha = grab("usr_sbin_sha256")
        usr_hex = usr_sha.split()[0] if re.match(r"^[0-9a-f]{64}", usr_sha) else UNKNOWN
        qf = grab("rpm_qf")
        if qf == UNKNOWN:
            qf = grab("rpm_qf_usr_sbin")
        qf_fields = {}
        mm = re.match(r"^([^|]+)\|([^|]+)\|([^|]+)\|([^|]+)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)$", grab("rpm_qf_fields"))
        if mm:
            qf_fields = {"name": mm.group(1), "version": mm.group(2), "release": mm.group(3), "arch": mm.group(4),
                         "buildhost": mm.group(5), "buildtime": mm.group(6), "vendor": mm.group(7), "packager": mm.group(8)}
        nf_fields = {}
        mm2 = re.match(r"^([^|]+)\|([^|]+)\|([^|]+)\|([^|]+)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)$", grab("rpm_nginx_fields"))
        if mm2:
            nf_fields = {"name": mm2.group(1), "version": mm2.group(2), "release": mm2.group(3), "arch": mm2.group(4),
                         "buildhost": mm2.group(5), "buildtime": mm2.group(6), "vendor": mm2.group(7), "packager": mm2.group(8)}
        def intp(prefix):
            v = grab(prefix)
            try:
                return int(v)
            except Exception:
                return UNKNOWN
        deleted = "(deleted)" in exe_link
        owned = ("not owned" not in qf) and (qf != UNKNOWN) and qf != ""
        if sha_hex == UNKNOWN:
            matches = UNKNOWN if (usr_hex != UNKNOWN or qf != UNKNOWN) else UNKNOWN
        else:
            matches = bool(usr_hex != UNKNOWN and sha_hex == usr_hex and owned and not deleted)
        ext["14_running_nginx_binary"] = {
            "master_pid": grab("master_pid"),
            "exe_link": exe_link,
            "exe_deleted": deleted,
            "exe_real": grab("exe_real"),
            "cmdline": grab("cmdline"),
            "exe_sha256": sha_hex,
            "usr_sbin_sha256": usr_hex,
            "rpm_qf": qf,
            "rpm_qf_fields": qf_fields,
            "rpm_nginx_fields": nf_fields,
            "rpm_verify_lines": _block(s14t, "rpm -Vf") or [],
            "rpm_nginx": grab("rpm_nginx"),
            "changelog_cve123633": intp("nginx_changelog_cve123633"),
            "changelog_cve42945": intp("nginx_changelog_cve42945"),
            "changelog_cve9256": intp("nginx_changelog_cve9256"),
            "changelog_head": _block(s14t, "nginx changelog head") or [],
            "running_exe_V": _block(s14t, "running exe -V") or [],
            "running_exe_v": grab("running exe -v"),
            "path_nginx_v": grab("path_nginx_v"),
            "which_nginx": grab("which_nginx"),
            "running_binary_matches_package": matches,
        }

    # [15] nginx_effective_config
    s15 = secs.get(15)
    if s15 is not None:
        s15t = "\n".join(s15)
        mm = re.search(r"^nginx_T_lines=(\d+)", s15t, re.M)
        filtered = _block(s15t, "nginx -T filtered: listen/server_name/location/proxy_pass/include/ssl") or []
        api = _block(s15t, "api location/proxy lines") or []
        ext["15_nginx_effective_config"] = {
            "nginx_T_lines": int(mm.group(1)) if mm else UNKNOWN,
            "listen_lines": [l for l in filtered if re.search(r"\blisten\b", l)],
            "proxy_lines": [l for l in filtered if "proxy_pass" in l],
            "api_location_or_proxy_lines": [l for l in api if l.strip()],
            "filtered_lines": filtered,
            "include_listing": _block(s15t, "include files") or [],
        }
    return ext


def parse_ver(v):
    m = re.match(r"^(\d+)\.(\d+)(?:\.(\d+))?", v)
    if not m:
        return None
    return tuple(int(x) for x in (m.group(1), m.group(2), m.group(3) or 0))


def polkit_state(p):
    pk = p.get("packages", {}).get("polkit")
    if not pk:
        return {"version": UNKNOWN, "pwnkit_vulnerable": UNKNOWN}
    ver, rel = pk.get("version"), pk.get("release")
    evr = "%s-%s" % (ver, rel)
    if ver != "0.112":
        return {"version": evr, "pwnkit_vulnerable": "REVIEW"}
    if rel == "26.el7":
        vuln = True
    elif rel.startswith("26.el7_"):
        vuln = False
    else:
        vuln = "REVIEW"
    return {"version": evr, "pwnkit_vulnerable": vuln, "pkexec_setuid": p.get("pkexec_setuid")}


def packagekit_state(pk, p5):
    if not pk.get("installed"):
        return {"present": False, "in_range": False, "backport_patched": None, "verdict": "NOT_APPLICABLE_ABSENT"}
    v = parse_ver(pk.get("package_version", UNKNOWN))
    if v is None:
        return {"present": True, "in_range": UNKNOWN, "backport_patched": UNKNOWN, "verdict": UNKNOWN}
    in_range = (1, 0, 2) <= v <= (1, 3, 4)
    chg = p5.get("packagekit_changelog_cve_2026_41651_entries", UNKNOWN)
    backport = True if isinstance(chg, int) and chg > 0 else (False if chg == 0 else UNKNOWN)
    if not in_range:
        verdict = "NOT_APPLICABLE_VERSION"
    elif backport is True:
        verdict = "NOT_APPLICABLE_BACKPORTED"
    else:
        verdict = "VULNERABLE_RANGE"
    return {"present": True, "version": pk.get("package_version"), "in_range": in_range, "backport_patched": backport, "verdict": verdict}


def sudo_state(p5):
    pk = p5.get("packages", {}).get("sudo")
    if not pk:
        return {"version": UNKNOWN, "cve_2021_3156_fixed": UNKNOWN}
    ver, rel = pk.get("version"), pk.get("release")
    evr = "%s-%s" % (ver, rel)
    if ver != "1.8.23":
        return {"version": evr, "cve_2021_3156_fixed": "REVIEW"}
    if rel.startswith("10.el7_9."):
        fixed = True
    elif rel == "10.el7":
        fixed = False
    else:
        fixed = "REVIEW"
    if p5.get("sudo_changelog_cve_2021_3156_entries", 0) > 0:
        fixed = True
    return {"version": evr, "cve_2021_3156_fixed": fixed}


def kernel_state(p1, p5, p9):
    k = p1.get("kernel_release", UNKNOWN)
    mods = p9.get("modules", {})
    if k == UNKNOWN:
        return {"kernel": UNKNOWN, "lab_3_10_profile": UNKNOWN, "crypto_candidates_closed": UNKNOWN}
    lab_profile = k.startswith("3.10.0-1160.el7")
    absent = all(mods.get(m) == "absent" for m in ("algif_aead", "algif_skcipher", "espintcp", "tls"))
    return {"kernel": k, "lab_3_10_profile": lab_profile, "crypto_candidates_closed": bool(lab_profile and absent)}


def glibc_state(p5):
    evr = p5.get("glibc", UNKNOWN)
    if evr == UNKNOWN:
        return {"glibc": UNKNOWN, "lab_2_17_profile": UNKNOWN}
    lab = bool(re.match(r"^2\.17-(317|326)\.el7", evr))
    return {"glibc": evr, "lab_2_17_profile": lab}


def decide(parsed):
    p1 = parsed["1_os_release_and_uname"]
    p2 = parsed["2_selinux_state"]
    p3 = parsed["3_nginx_selinux_context"]
    p4 = parsed["4_nginx_launch_management"]
    p5 = parsed["5_component_versions"]
    p6 = parsed["6_httpd_tmp_exec"]
    p7 = parsed["7_worker_uid_gid_capabilities"]
    p8 = parsed["8_packagekit_state"]
    p9 = parsed["9_lab_transfer_extras"]

    ge = p2.get("getenforce", UNKNOWN)
    wctxs = p3.get("worker_contexts") or []
    domains = set()
    for c in wctxs:
        if ":httpd_t:" in c:
            domains.add("httpd_t")
        elif ":unconfined_t:" in c:
            domains.add("unconfined_t")
        elif c:
            domains.add("other:" + c)
    worker_domain = next(iter(domains)) if len(domains) == 1 else (UNKNOWN if not domains else "MIXED:" + ",".join(sorted(domains)))
    tmp = p6.get("getsebool", UNKNOWN)
    pol = polkit_state(p5)
    pk = packagekit_state(p8, p5)
    su = sudo_state(p5)
    kn = kernel_state(p1, p5, p9)
    gl = glibc_state(p5)

    res = {
        "A_worker_domain": worker_domain if worker_domain != UNKNOWN else UNKNOWN,
        "B_selinux_state": ge,
        "C_packagekit_present_and_in_range": (
            ("ABSENT" if not pk.get("present") else ("YES" if pk.get("in_range") is True else ("NO" if pk.get("in_range") is False else UNKNOWN)))
            if ge != UNKNOWN else UNKNOWN
        ),
        "C_packagekit_detail": pk,
        "polkit_detail": pol,
        "sudo_detail": su,
        "kernel_detail": kn,
        "glibc_detail": gl,
        "httpd_tmp_exec": tmp,
        "launch_manager": {
            "fragment_path": p4.get("fragment_path"),
            "exec_start": p4.get("exec_start"),
            "pm2_present": p4.get("pm2_present"),
            "panel_paths": p4.get("panel_paths"),
            "rc_local_nginx_launch": p4.get("rc_local_nginx_launch"),
        },
        "worker_runtime": {
            "uid_gid": p7.get("worker_uid_gid"),
            "cap_eff": p7.get("worker_cap_eff"),
            "no_new_privs": p7.get("worker_no_new_privs"),
            "seccomp": p7.get("worker_seccomp"),
            "in_container": p7.get("in_container"),
            "systemd_detect_virt": p7.get("systemd_detect_virt"),
        },
        "candidates": {},
        "D_applicable_candidate": UNKNOWN,
        "E_stage1_required_context": (
            "Code execution INSIDE the nginx worker process/domain (same UID/GID, same SELinux domain, "
            "same capabilities/NoNewPrivs/Seccomp). App-layer data access, admin gate token, or a Go/PocketBase "
            "request handler does NOT satisfy this."
        ),
    }

    sctp = parsed.get("10_sctp_state", {})
    fw = parsed.get("11_firewall_proto132", {})
    wnc = parsed.get("12_worker_net_caps", {})
    _mpid = (p3.get("master") or {}).get("pid") if isinstance(p3.get("master"), dict) else None
    _wcaps = [c for c in wnc.get("workers", []) if c.get("pid") != _mpid] if isinstance(wnc.get("workers"), list) else []
    _worker_net_raw_eff = any(c.get("cap_net_raw_eff") for c in _wcaps) if _wcaps else UNKNOWN
    _worker_net_raw_bnd = any(c.get("cap_net_raw_bnd") for c in _wcaps) if _wcaps else UNKNOWN
    usr = parsed.get("13_userns_limits", {})
    binv = parsed.get("14_running_nginx_binary", {})
    cfg = parsed.get("15_nginx_effective_config", {})
    res["extended_checks"] = {
        "sctp": {
            "loaded": sctp.get("loaded", "SECTION_NOT_IN_SNAPSHOT"),
            "listeners_present": sctp.get("listeners_present", "SECTION_NOT_IN_SNAPSHOT"),
            "associations_present": sctp.get("associations_present", "SECTION_NOT_IN_SNAPSHOT"),
            "addip_enable": sctp.get("addip_enable", "SECTION_NOT_IN_SNAPSHOT"),
            "auth_enable": sctp.get("auth_enable", "SECTION_NOT_IN_SNAPSHOT"),
            "sysctls_present": sctp.get("sysctls_present", "SECTION_NOT_IN_SNAPSHOT"),
        },
        "firewall_proto132": {
            "explicit_sctp_rule_present": fw.get("explicit_sctp_rule_present", "SECTION_NOT_IN_SNAPSHOT"),
            "firewalld_active": fw.get("firewalld_active", "SECTION_NOT_IN_SNAPSHOT"),
            "iptables_policies": fw.get("iptables_policies", "SECTION_NOT_IN_SNAPSHOT"),
            "rules": fw.get("iptables_sctp_or_132_rules", "SECTION_NOT_IN_SNAPSHOT"),
        },
        "worker_net_caps": {
            "any_worker_cap_net_raw_eff": _worker_net_raw_eff if _wcaps else "SECTION_NOT_IN_SNAPSHOT",
            "any_worker_cap_net_raw_bnd": _worker_net_raw_bnd if _wcaps else "SECTION_NOT_IN_SNAPSHOT",
            "worker_caps": _wcaps,
            "selinux_packet_socket": wnc.get("selinux_packet_socket", "SECTION_NOT_IN_SNAPSHOT"),
            "proc_net_packet_entries": wnc.get("proc_net_packet_entries", "SECTION_NOT_IN_SNAPSHOT"),
        },
        "userns": {
            "max_user_namespaces": usr.get("max_user_namespaces", "SECTION_NOT_IN_SNAPSHOT"),
            "unprivileged_userns_clone": usr.get("unprivileged_userns_clone", "SECTION_NOT_IN_SNAPSHOT"),
            "dmesg_restrict": usr.get("dmesg_restrict", "SECTION_NOT_IN_SNAPSHOT"),
        },
        "running_nginx_binary": {
            "exe_real": binv.get("exe_real", "SECTION_NOT_IN_SNAPSHOT"),
            "exe_deleted": binv.get("exe_deleted", "SECTION_NOT_IN_SNAPSHOT"),
            "rpm_qf": binv.get("rpm_qf", "SECTION_NOT_IN_SNAPSHOT"),
            "rpm_nginx": binv.get("rpm_nginx", "SECTION_NOT_IN_SNAPSHOT"),
            "running_binary_matches_package": binv.get("running_binary_matches_package", "SECTION_NOT_IN_SNAPSHOT"),
            "changelog_cve123633": binv.get("changelog_cve123633", "SECTION_NOT_IN_SNAPSHOT"),
            "changelog_cve42945": binv.get("changelog_cve42945", "SECTION_NOT_IN_SNAPSHOT"),
            "changelog_cve9256": binv.get("changelog_cve9256", "SECTION_NOT_IN_SNAPSHOT"),
        },
        "nginx_config": {
            "nginx_T_lines": cfg.get("nginx_T_lines", "SECTION_NOT_IN_SNAPSHOT"),
            "api_location_or_proxy_lines": cfg.get("api_location_or_proxy_lines", "SECTION_NOT_IN_SNAPSHOT"),
        },
    }
    res["stage1_priority_notes"] = {
        "P1_sctp_exposure": (
            "host snapshot: sctp loaded=%s listeners=%s addip_enable=%s; external SCTP exposure is checked separately from VPS"
            % (sctp.get("loaded", UNKNOWN), sctp.get("listeners_present", UNKNOWN), sctp.get("addip_enable", UNKNOWN))
        ),
        "P2_nginx_backport_and_api_proxy": (
            "running binary matches package=%s; rpm=%s; CVE-2026-123633 changelog hits=%s; nginx -T lines=%s"
            % (binv.get("running_binary_matches_package", UNKNOWN), binv.get("rpm_nginx", UNKNOWN),
               binv.get("changelog_cve123633", UNKNOWN), cfg.get("nginx_T_lines", UNKNOWN))
        ),
        "P3_worker_sctp_packet_socket": (
            "cap_net_raw_eff=%s; selinux packet_socket=%s; selinux sctp_socket=%s; max_user_namespaces=%s"
            % (_worker_net_raw_eff,
               (wnc.get("selinux_packet_socket") or {}).get("status", UNKNOWN) if isinstance(wnc.get("selinux_packet_socket"), dict) else UNKNOWN,
               (wnc.get("selinux_sctp_socket") or {}).get("status", UNKNOWN) if isinstance(wnc.get("selinux_sctp_socket"), dict) else UNKNOWN,
               usr.get("max_user_namespaces", UNKNOWN))
        ),
        "P4_pwnkit": "see candidates.pwnkit (requires Enforcing + unconfined_t + unpatched polkit + setuid pkexec)",
    }

    if ge != "Enforcing":
        res["D_applicable_candidate"] = UNKNOWN
        res["D_reason"] = "SELinux state is %s: lab did not test Permissive/Disabled -> UNKNOWN (not treated as unconfined_t)" % ge
        res["candidates"] = {"pwnkit": UNKNOWN, "packagekit": UNKNOWN, "sudo": UNKNOWN}
        return res

    if worker_domain == "httpd_t":
        pwn = "BLOCKED_AVC" if tmp == "off" else ("CONFINED_ROOT_ONLY" if tmp == "on" else UNKNOWN)
        res["candidates"]["pwnkit"] = {
            "verdict": pwn,
            "detail": "worker httpd_t; httpd_tmp_exec=%s; polkit=%s vulnerable=%s" % (tmp, pol.get("version"), pol.get("pwnkit_vulnerable")),
        }
        res["candidates"]["packagekit"] = {"verdict": "BLOCKED_SELINUX_DBUS", "detail": "httpd_t -> packagekitd D-Bus denied in lab; installed=%s in_range=%s" % (pk.get("present"), pk.get("in_range"))}
        res["candidates"]["sudo"] = {"verdict": "NOT_APPLICABLE_HTTPD_T", "detail": "no type_transition under httpd_t; cve_2021_3156_fixed=%s" % su.get("cve_2021_3156_fixed")}
        if tmp == "on":
            res["D_applicable_candidate"] = "CONFINED_ROOT_ONLY (PwnKit under httpd_t yields uid 0 in httpd_t; /etc/shadow denied; not full root)"
        else:
            res["D_applicable_candidate"] = "NONE_IN_WORKER_DOMAIN"
        res["D_reason"] = "Enforcing + httpd_t: lab-proven blocked (PwnKit AVC with tmp_exec=off; PackageKit D-Bus denied; sudo no transition). Do not re-run these paths."
        return res

    if worker_domain == "unconfined_t":
        cands = []
        if pol.get("pwnkit_vulnerable") is True and pol.get("pkexec_setuid") is True:
            res["candidates"]["pwnkit"] = {"verdict": "APPLICABLE", "detail": "unconfined_t + polkit %s unpatched + setuid pkexec -> lab full root" % pol.get("version")}
            cands.append("pwnkit")
        elif pol.get("pwnkit_vulnerable") is False:
            res["candidates"]["pwnkit"] = {"verdict": "NOT_APPLICABLE_FIXED", "detail": "polkit %s patched" % pol.get("version")}
        else:
            res["candidates"]["pwnkit"] = {"verdict": UNKNOWN, "detail": "polkit=%s vulnerable=%s setuid=%s" % (pol.get("version"), pol.get("pwnkit_vulnerable"), pol.get("pkexec_setuid"))}
        if pk.get("verdict") == "VULNERABLE_RANGE":
            res["candidates"]["packagekit"] = {"verdict": "APPLICABLE", "detail": "unconfined_t + PackageKit %s in 1.0.2-1.3.4 + D-Bus policy present=%s -> lab euid 0 (2/2)" % (pk.get("version"), p8.get("dbus_policy_present"))}
            cands.append("packagekit")
        else:
            res["candidates"]["packagekit"] = {"verdict": pk.get("verdict"), "detail": "installed=%s version=%s" % (pk.get("present"), pk.get("version"))}
        if su.get("cve_2021_3156_fixed") is False:
            res["candidates"]["sudo"] = {"verdict": "UNKNOWN_UNTESTED", "detail": "unconfined_t + sudo %s unpatched; lab did not test this combination" % su.get("version")}
            cands.append("sudo?")
        else:
            res["candidates"]["sudo"] = {"verdict": "NOT_APPLICABLE_FIXED", "detail": "sudo %s fixed=%s" % (su.get("version"), su.get("cve_2021_3156_fixed"))}
        if cands:
            res["D_applicable_candidate"] = "CANDIDATES:" + ",".join(cands)
            res["D_reason"] = "Enforcing + unconfined_t: stage-II amplifier present; still needs Stage I worker-domain code execution (root chain stays 0 remotely)."
        else:
            res["D_applicable_candidate"] = "NONE"
            res["D_reason"] = "Enforcing + unconfined_t but no lab-proven candidate condition met"
        return res

    res["D_applicable_candidate"] = UNKNOWN
    res["D_reason"] = "worker domain is %s: not mapped to either lab branch; evaluate separately" % worker_domain
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("snapshot")
    ap.add_argument("--label", default="TARGET")
    ap.add_argument("--out-dir", default=HERE)
    ap.add_argument("--update-target", action="store_true")
    args = ap.parse_args()

    raw = read_text(args.snapshot)
    sha = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    parsed = parse_snapshot(raw)
    res = decide(parsed)
    m = re.search(r"^=== PHASE32B_SNAPSHOT_BEGIN (\S+) host=(\S+) ===", raw, re.M)
    meta = {
        "label": args.label,
        "source_file": os.path.basename(args.snapshot),
        "source_sha256": sha,
        "snapshot_begin_utc": m.group(1) if m else UNKNOWN,
        "snapshot_host": m.group(2) if m else UNKNOWN,
        "processed_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sections_found": parsed["sections_found"],
        "missing_sections": [i for i in range(1, 16) if i not in parsed["sections_found"]],
        "v3_sections_missing": [i for i in (10, 11, 12, 13, 14, 15) if i not in parsed["sections_found"]],
    }
    parsed_out = {"meta": meta, "parsed": parsed, "decision": res}
    os.makedirs(args.out_dir, exist_ok=True)
    with io.open(os.path.join(args.out_dir, "snapshot_parsed.json"), "w", encoding="utf-8", newline="") as f:
        json.dump(parsed_out, f, ensure_ascii=False, indent=2)
    with io.open(os.path.join(args.out_dir, "decision_result.json"), "w", encoding="utf-8", newline="") as f:
        json.dump({"meta": meta, "answers": res}, f, ensure_ascii=False, indent=2)

    md = []
    md.append("# Snapshot decision result (%s)" % args.label)
    md.append("")
    md.append("- source: `%s` (sha256 `%s`)" % (meta["source_file"], sha[:16] + "..."))
    md.append("- snapshot: `%s` host=`%s`" % (meta["snapshot_begin_utc"], meta["snapshot_host"]))
    md.append("- missing sections: %s" % (meta["missing_sections"] or "none"))
    md.append("")
    md.append("| Question | Value |")
    md.append("|---|---|")
    for k in ("A_worker_domain", "B_selinux_state", "C_packagekit_present_and_in_range", "D_applicable_candidate", "E_stage1_required_context"):
        md.append("| %s | %s |" % (k, res[k]))
    md.append("")
    md.append("- D reason: %s" % res.get("D_reason"))
    md.append("")
    md.append("## Extended checks (collector v3, sections 10-15)")
    md.append("")
    md.append("```json")
    md.append(json.dumps(res.get("extended_checks", {}), ensure_ascii=False, indent=2))
    md.append("```")
    md.append("")
    md.append("## Stage I priority notes")
    md.append("")
    for k, v in res.get("stage1_priority_notes", {}).items():
        md.append("- **%s**: %s" % (k, v))
    md.append("")
    md.append("## Candidates")
    md.append("")
    for k, v in res.get("candidates", {}).items():
        if isinstance(v, dict):
            md.append("- **%s**: %s — %s" % (k, v.get("verdict"), v.get("detail")))
        else:
            md.append("- **%s**: %s" % (k, v))
    md.append("")
    md.append("## Key known values")
    md.append("")
    md.append("```json")
    md.append(json.dumps({
        "os": parsed["1_os_release_and_uname"],
        "selinux": parsed["2_selinux_state"],
        "master_context": parsed["3_nginx_selinux_context"]["master_context"],
        "worker_contexts": parsed["3_nginx_selinux_context"]["worker_contexts"],
        "launch": parsed["4_nginx_launch_management"],
        "versions": {k: parsed["5_component_versions"][k] for k in ("polkit", "sudo", "packagekit", "kernel", "glibc", "nginx", "openssl", "pkexec_setuid")},
        "httpd_tmp_exec": parsed["6_httpd_tmp_exec"],
        "worker_runtime": {k: parsed["7_worker_uid_gid_capabilities"][k] for k in ("worker_uid_gid", "worker_cap_eff", "worker_no_new_privs", "worker_seccomp", "in_container", "systemd_detect_virt")},
        "packagekit": parsed["8_packagekit_state"],
        "extras": parsed["9_lab_transfer_extras"],
    }, ensure_ascii=False, indent=2))
    md.append("```")
    with io.open(os.path.join(args.out_dir, "decision_result.md"), "w", encoding="utf-8", newline="") as f:
        f.write("\n".join(md) + "\n")

    if args.update_target:
        if args.label != "TARGET":
            sys.exit("--update-target requires --label TARGET")
        tgt = os.path.join(HERE, "runtime_snapshot.json")
        with io.open(tgt, "r", encoding="utf-8") as f:
            t = json.load(f)
        t["snapshot"].update({
            "status": "PROVIDED",
            "source": os.path.basename(args.snapshot),
            "sha256": sha,
            "collected_at_utc": meta["snapshot_begin_utc"],
            "received_at_utc": meta["processed_at_utc"],
            "artifact_path": os.path.relpath(args.snapshot, os.path.dirname(HERE)).replace("\\", "/"),
        })
        t["host_access"]["authorized_host_access"] = True
        t["parsed_snapshot"] = parsed
        t["derived"].update({
            "A_worker_domain": res["A_worker_domain"],
            "B_selinux_state": res["B_selinux_state"],
            "C_packagekit_present_and_in_range": res["C_packagekit_present_and_in_range"],
            "D_stage2_candidate_on_real_worker": res["D_applicable_candidate"],
            "D_reason": res.get("D_reason"),
        })
        t["unknowns"] = [u for u in t.get("unknowns", []) if not (
            u.startswith("derived.") or
            u in ("1_os_release_and_uname", "2_selinux_state", "3_nginx_selinux_context", "4_nginx_launch_management",
                  "5_component_versions", "6_httpd_tmp_exec", "7_worker_uid_gid_capabilities", "8_packagekit_state")
        )]
        with io.open(tgt, "w", encoding="utf-8", newline="") as f:
            json.dump(t, f, ensure_ascii=False, indent=2)
        print("updated", tgt)

    print("label=%s sections=%s missing=%s" % (args.label, meta["sections_found"], meta["missing_sections"]))
    print("A=%s B=%s C=%s D=%s" % (res["A_worker_domain"], res["B_selinux_state"], res["C_packagekit_present_and_in_range"], res["D_applicable_candidate"]))


if __name__ == "__main__":
    main()
