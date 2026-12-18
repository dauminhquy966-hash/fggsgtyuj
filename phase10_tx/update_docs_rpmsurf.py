#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append PH10-RPM-SURF-01 (nginx.org EL7 RPM default install surface audit) to REPORT/README/HANDOVER/memory/findings."""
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
EV = os.path.join(ROOT, "c7lab", "evidence", "stage2c_rpm_surface_audit.txt")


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


ev_bytes = os.path.getsize(EV)
print("stage2c evidence bytes:", ev_bytes)

# ---------- REPORT.md ----------
r = read(REPORT)
sec = """## 3.19 阶段 II-C（PH10-RPM-SURF-01）：nginx.org EL7 RPM 默认安装面审计（worker 视角，2026-12-18 02:57 UTC，目标零请求）

承接 §3.17（阶段 II-B，源码编译靶容器）与 §3.18（EL7 RPM 靶容器 `c7rpm`），本轮审计 nginx.org EL7 RPM 默认安装/运行面（`nginx-1.20.1-1.el7.ngx`，glibc 2.17-317，另装 `logrotate-3.8.6-19.el7` 以还原主机 daily 任务）：脚本 `c7lab/scripts/stage2/stage2c_rpm_surface_audit.sh`，证据 `c7lab/evidence/stage2c_rpm_surface_audit.txt`（6558 B）。

- **构建参数（`nginx -V`）**：gcc 4.8.5，OpenSSL 1.0.2k-fips；`--prefix=/etc/nginx --pid-path=/var/run/nginx.pid --lock-path=/var/run/nginx.lock --http-*-temp-path=/var/cache/nginx/*_temp`；`--with-cc-opt='-O2 -g -pipe -Wall -Wp,-D_FORTIFY_SOURCE=2 -fexceptions -fstack-protector-strong --param=ssp-buffer-size=4 -grecord-gcc-switches -m64 -mtune=generic -fPIC'`、`--with-ld-opt='-Wl,-z,relro -Wl,-z,now -pie'`；模块含 `http_v2`、`stream`、`mail`、`realip`、`secure_link`、`slice`、`stub_status` 等。
- **静态权限（安装后）**：`/etc/nginx`、`/etc/nginx/conf.d`、`/usr/share/nginx/html`、`/var/log/nginx`、`/var/cache/nginx` 均 `root:root 0755`；`/etc/nginx/nginx.conf`、`/etc/logrotate.d/nginx`、`/usr/lib/systemd/system/nginx.service`、`/usr/sbin/nginx` 均 `root:root`（0644/0644/0644/0755）；`/run` 为 `root:root 0755`（`/var/run -> ../run`）。
- **默认路径运行态（master 为 root）**：启动后 master 创建 `/var/cache/nginx/{client_temp,fastcgi_temp,proxy_temp,scgi_temp,uwsgi_temp}`，模式 **700 `nginx:root`**；`/var/log/nginx/{access,error}.log` 为 **640 `nginx:adm`**；`/run/nginx.pid` 为 `root:root 0644`。
- **worker（nginx 用户）可写面**：`access.log`、`error.log`（可写）、`/var/cache/nginx/client_temp`（可写，实测 `touch` 创建成功）；**不可写**：`/var/log/nginx` 目录（`touch` 拒绝，不能新建/替换文件或做符号链接交换）、`/run`（拒绝）、`/etc/nginx`、`/etc/nginx/nginx.conf`、`/etc/nginx/conf.d`、`/etc/logrotate.d/nginx`、`/usr/lib/systemd/system/nginx.service`、`/usr/sbin/nginx`、`/usr/share/nginx/html`。
- **root 侧消费者**：
  - systemd unit：`ExecStart=/usr/sbin/nginx -c /etc/nginx/nginx.conf`；`ExecReload`/`ExecStop` 为 `/bin/sh -c "/bin/kill -s HUP|TERM $(/bin/cat /var/run/nginx.pid)"` —— pid 文件在 root-only 的 `/run`，nginx 用户不可篡改；unit 与二进制 root-owned。
  - logrotate：`/etc/cron.daily/logrotate` 以 root 执行 `/usr/sbin/logrotate -s /var/lib/logrotate/logrotate.status /etc/logrotate.conf`；全局 `include /etc/logrotate.d`；nginx 片段（root 0644）对 `/var/log/nginx/*.log` 每日轮转、`create 640 nginx adm`、`postrotate kill -USR1 \\`cat /var/run/nginx.pid\\``。日志目录 `0755 root:root` 不可被 nginx 写入新文件，故无法做日志文件替换/符号链接攻击；worker 仅能向既有日志文件追加内容（日志注入面，非 root 向量）。
- **判定**：nginx.org EL7 RPM 默认安装面下，nginx worker 可写对象仅 2 个日志文件 + 5 个 `700 nginx:root` 的缓存临时目录；所有 root 侧消费的文件/配置/二进制/pid 均不可被 nginx 改写，无 worker→root 本地路径。加固要点：保持默认路径（不要把 `*_temp_path`/日志/pid 指到 nginx 可写或他人可写目录）；`/etc/logrotate.d/nginx` 与 unit 保持 root-owned；可选的 unit 加固 `ProtectSystem=full`、`PrivateTmp=true`（不影响 worker 读写日志与缓存的前提下）。已补入 `REMEDIATION_TX.md §3.3` 第 4 条。

"""
if "PH10-RPM-SURF-01" not in r:
    anchor = "\n## 4. 产物清单"
    must(anchor in r, "REPORT anchor 4")
    r = r.replace(anchor, "\n" + sec + anchor, 1)
    bullet = ("- `phase10_tx/c7lab/scripts/stage2/stage2c_rpm_surface_audit.sh`、`phase10_tx/c7lab/evidence/stage2c_rpm_surface_audit.txt`：阶段 II-C "
              "nginx.org EL7 RPM 默认安装面审计（构建参数、静态/运行态权限、logrotate/systemd 消费者、worker 可写面；2026-12-18，目标零请求）。\n")
    must("\n## 5. 下一步" in r, "REPORT anchor 5")
    r = r.replace("\n## 5. 下一步", bullet + "\n## 5. 下一步", 1)
    write(REPORT, r)
print("REPORT updated:", "PH10-RPM-SURF-01" in read(REPORT))

# ---------- findings ----------
data = json.loads(read(FINDINGS))
if "PH10-RPM-SURF-01" not in [f.get("id") for f in data["findings"]]:
    data["findings"].append({
        "id": "PH10-RPM-SURF-01",
        "title": "Stage II-C: nginx.org EL7 RPM default install surface audit from the worker perspective (c7rpm): worker-writable only 2 log files (640 nginx:adm) + 5 cache temp dirs (700 nginx:root); /var/log/nginx dir, /run, /etc/nginx, logrotate snippet, systemd unit, binary all root-owned/not writable; no worker->root path; build flags include FORTIFY_SOURCE=2, stack-protector-strong, PIE/RELRO/BIND_NOW",
        "ts_utc": "2026-12-18T02:57Z",
        "target_requests": 0,
        "writes": "none on target; read-only audit + temporary test nginx (127.0.0.1:19324) inside local container c7rpm on VPS 104.248.156.75",
        "lab": "c7rpm = centos:7 + nginx-1.20.1-1.el7.ngx.x86_64.rpm + logrotate-3.8.6-19.el7.x86_64.rpm (glibc 2.17-317)",
        "build_flags": {"gcc": "4.8.5", "openssl": "1.0.2k-fips", "cc_opt": "-O2 -g -pipe -Wall -Wp,-D_FORTIFY_SOURCE=2 -fexceptions -fstack-protector-strong --param=ssp-buffer-size=4 -grecord-gcc-switches -m64 -mtune=generic -fPIC", "ld_opt": "-Wl,-z,relro -Wl,-z,now -pie", "prefix": "/etc/nginx", "pid": "/var/run/nginx.pid", "temp_paths": "/var/cache/nginx/{client,proxy,fastcgi,uwsgi,scgi}_temp"},
        "static_perms": {"/etc/nginx": "root:root 755", "/etc/nginx/nginx.conf": "root:root 644", "/etc/nginx/conf.d": "root:root 755", "/usr/share/nginx/html": "root:root 755", "/var/log/nginx": "root:root 755", "/var/cache/nginx": "root:root 755", "/usr/sbin/nginx": "root:root 755", "/etc/logrotate.d/nginx": "root:root 644", "/usr/lib/systemd/system/nginx.service": "root:root 644", "/run": "root:root 755"},
        "runtime_perms": {"/var/cache/nginx/client_temp": "700 nginx:root", "/var/cache/nginx/proxy_temp": "700 nginx:root", "/var/cache/nginx/fastcgi_temp": "700 nginx:root", "/var/cache/nginx/uwsgi_temp": "700 nginx:root", "/var/cache/nginx/scgi_temp": "700 nginx:root", "/var/log/nginx/access.log": "640 nginx:adm", "/var/log/nginx/error.log": "640 nginx:adm", "/run/nginx.pid": "root:root 644"},
        "worker_writable": ["/var/log/nginx/access.log", "/var/log/nginx/error.log", "/var/cache/nginx/{client,proxy,fastcgi,uwsgi,scgi}_temp"],
        "worker_not_writable": ["/var/log/nginx (dir; touch denied)", "/run", "/run/nginx.pid", "/etc/nginx", "/etc/nginx/nginx.conf", "/etc/nginx/conf.d", "/etc/logrotate.d/nginx", "/usr/lib/systemd/system/nginx.service", "/usr/sbin/nginx", "/usr/share/nginx/html"],
        "root_consumers": {"systemd": "ExecStart=/usr/sbin/nginx -c /etc/nginx/nginx.conf; ExecReload/Stop=/bin/sh -c kill -s HUP|TERM $(cat /var/run/nginx.pid)", "logrotate": "/etc/cron.daily/logrotate runs /usr/sbin/logrotate -s /var/lib/logrotate/logrotate.status /etc/logrotate.conf as root; snippet /etc/logrotate.d/nginx rotates /var/log/nginx/*.log, create 640 nginx adm, postrotate kill -USR1 `cat /var/run/nginx.pid`"},
        "conclusion": "default nginx.org EL7 RPM install surface yields no worker->root local path; worker can only append to the two log files and write inside the five 700 nginx:root temp dirs; log dir root-owned prevents symlink swap; pid in root-only /run; hardening notes updated in REMEDIATION_TX 3.3 item 4",
        "evidence": ["phase10_tx/c7lab/evidence/stage2c_rpm_surface_audit.txt"],
        "scripts": ["phase10_tx/c7lab/scripts/stage2/stage2c_rpm_surface_audit.sh"]
    })
    write(FINDINGS, json.dumps(data, ensure_ascii=False, indent=2))
print("findings count:", len(json.loads(read(FINDINGS))["findings"]))

# ---------- README.md ----------
rd = read(README)
if "PH10-RPM-SURF-01" not in rd:
    anchor = "\n## 21. 阶段十四（bbr 专线）"
    must(anchor in rd, "README anchor")
    rb = ("- **PH10-RPM-SURF-01（阶段 II-C：nginx.org EL7 RPM 默认安装面审计，worker 视角，2026-12-18 02:57 UTC，目标零请求）**：`c7rpm`（nginx-1.20.1-1.el7.ngx + logrotate-3.8.6）默认路径启动实测："
          "worker 可写仅 `/var/log/nginx/{access,error}.log`（640 nginx:adm）与 5 个 `/var/cache/nginx/*_temp`（700 nginx:root）；`/var/log/nginx` 目录、`/run`（含 `nginx.pid`）、`/etc/nginx`、`/etc/logrotate.d/nginx`、`/usr/lib/systemd/system/nginx.service`、`/usr/sbin/nginx` 均不可写；"
          "root 侧 systemd unit 与 `cron.daily/logrotate`（`create 640 nginx adm` + `kill -USR1 \\`cat /var/run/nginx.pid\\``）消费对象均 root-owned、日志目录不可被 nginx 新建/替换文件 → 默认安装面无 worker→root 路径；构建参数含 `-D_FORTIFY_SOURCE=2`、`-fstack-protector-strong`、`-pie/-z relro/-z now`；"
          "加固要点补入 `REMEDIATION_TX.md §3.3` 第 4 条。\n")
    rd = rd.replace(anchor, rb + anchor, 1)
    write(README, rd)
print("README updated:", "PH10-RPM-SURF-01" in read(README))

# ---------- HANDOVER.md ----------
hd = read(HANDOVER)
if "PH10-RPM-SURF-01" not in hd:
    anchor_row = "| PH10-RIFT-RPM-01 | 能力证明（本地） |"
    must(anchor_row in hd, "HANDOVER row anchor")
    idx = hd.find(anchor_row)
    end = hd.find("\n", idx)
    row = ("\n| PH10-RPM-SURF-01 | 阴性（本地审计） | 阶段 II-C：nginx.org EL7 RPM 默认安装面（`c7rpm` + logrotate-3.8.6）worker 视角审计：可写仅 `access/error.log`（640 nginx:adm）+ 5 个 `/var/cache/nginx/*_temp`（700 nginx:root）；"
           "`/var/log/nginx` 目录、`/run`、`/etc/nginx`、`/etc/logrotate.d/nginx`、unit、二进制均不可写；logrotate/systemd 的 root 消费者对象不可篡改 → 无 worker→root 路径；构建含 FORTIFY_SOURCE=2/stack-protector-strong/PIE/RELRO/BIND_NOW | 阴性；`phase10_tx/REPORT.md §3.19`、`c7lab/evidence/stage2c_rpm_surface_audit.txt`；加固补入 REMEDIATION_TX §3.3 |")
    hd = hd[:end] + row + hd[end:]
    old8 = "| tx 阶段 I 移植（EL7 RPM 构建） |"
    must(old8 in hd, "HANDOVER sec8 anchor")
    i8 = hd.find(old8)
    e8 = hd.find("\n", i8)
    row8 = "\n| tx RPM 默认安装面审计（阶段 II-C） | **已做（本地阴性）**：worker 可写仅 2 日志 + 5 个 700 nginx:root 缓存临时目录；日志目录/run/配置/logrotate/unit/二进制均不可写，root 消费者对象不可篡改（PH10-RPM-SURF-01，REPORT §3.19） | 无本地路径；运营加固见 `REMEDIATION_TX.md §3.3` 第 4 条 |"
    hd = hd[:e8] + row8 + hd[e8:]
    write(HANDOVER, hd)
print("HANDOVER updated:", "PH10-RPM-SURF-01" in read(HANDOVER))

# ---------- memory ----------
m = read(MEMORY)
if "PH10-RPM-SURF-01" not in m:
    entry = ("\n## 2026-12-18 10:57 CST 阶段 II-C：nginx.org EL7 RPM 默认安装面审计（PH10-RPM-SURF-01，目标零请求）\n"
             "- 容器 `c7rpm`（nginx-1.20.1-1.el7.ngx，glibc 2.17-317）加装 `logrotate-3.8.6-19.el7`；脚本 `c7lab/scripts/stage2/stage2c_rpm_surface_audit.sh`，输出 `c7lab/evidence/stage2c_rpm_surface_audit.txt`（%d B）。\n"
             "- 构建参数：gcc 4.8.5、OpenSSL 1.0.2k-fips、`-O2 -g -pipe -Wall -Wp,-D_FORTIFY_SOURCE=2 -fexceptions -fstack-protector-strong --param=ssp-buffer-size=4 -grecord-gcc-switches -m64 -mtune=generic -fPIC`、`-Wl,-z,relro -Wl,-z,now -pie`；prefix /etc/nginx、pid /var/run/nginx.pid、temp /var/cache/nginx/*_temp；含 http_v2/stream/mail/realip/secure_link/slice/stub_status 等模块。\n"
             "- 静态权限：/etc/nginx、conf.d、/usr/share/nginx/html、/var/log/nginx、/var/cache/nginx 均 root:root 0755；nginx.conf、/etc/logrotate.d/nginx、nginx.service 0644 root、/usr/sbin/nginx 0755 root；/run root 0755（/var/run->../run）。\n"
             "- 运行态（默认路径启动，listen 127.0.0.1:19324）：master 创建 /var/cache/nginx/{client,fastcgi,proxy,scgi,uwsgi}_temp 700 nginx:root；/var/log/nginx/{access,error}.log 640 nginx:adm；/run/nginx.pid root:root 644。\n"
             "- worker 可写：两日志文件（可写）+ client_temp（touch 成功）；/var/log/nginx 目录 touch 拒绝、/run 拒绝、/etc/nginx、/etc/logrotate.d/nginx、nginx.service、/usr/sbin/nginx、/usr/share/nginx/html 均不可写。\n"
             "- root 消费者：systemd unit ExecStart /usr/sbin/nginx -c /etc/nginx/nginx.conf，ExecReload/Stop `/bin/sh -c kill -s HUP|TERM $(cat /var/run/nginx.pid)`；/etc/cron.daily/logrotate 以 root 跑 `/usr/sbin/logrotate -s /var/lib/logrotate/logrotate.status /etc/logrotate.conf`，/etc/logrotate.d/nginx `create 640 nginx adm` + postrotate `kill -USR1 \\`cat /var/run/nginx.pid\\``；日志目录 0755 root 不可被 nginx 新建文件 → 无法替换/符号链接攻击。\n"
             "- 判定：默认安装面无 worker→root 路径；加固要点补入 REMEDIATION_TX §3.3 第 4 条（可写面精确为 2 日志 + 5 个 700 nginx:root 临时目录）。\n"
             "- 产物：REPORT §3.19 + §4、findings PH10-RPM-SURF-01（共 %d 条）、README §21、HANDOVER §3.1.1/§8、memory；同步 GitHub。\n"
             ) % (ev_bytes, len(json.loads(read(FINDINGS))["findings"]))
    write(MEMORY, m + entry)
print("MEMORY updated:", "PH10-RPM-SURF-01" in read(MEMORY))

ok = True
for name, p in [("REPORT", REPORT), ("README", README), ("HANDOVER", HANDOVER), ("MEMORY", MEMORY)]:
    hit = "PH10-RPM-SURF-01" in read(p)
    print("verify %-8s: %s" % (name, hit)); ok = ok and hit
fd = json.loads(read(FINDINGS))
print("verify findings:", len(fd["findings"]), "last:", fd["findings"][-1]["id"])
print("ALL_OK:", ok)
