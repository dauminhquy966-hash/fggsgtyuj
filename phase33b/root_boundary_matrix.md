# PHASE33-B — 进程身份 × 提权边界矩阵（root_boundary_matrix）

> 目标：`yjkftzczczc.yjkft.bbroot.com`（`206.187.201.175`）
> 当前无快照 → 目标实际落在哪一行 **UNKNOWN**。下表是"若取得执行权，各身份能触及的边界"。

## 1. 身份矩阵

| Node 运行身份 | 已能影响 | Dirty Wrap（CVE-2026-145930）能否利用 | SCTPhantom（CVE-2026-64564）能否利用 | 到宿主 root 的额外门槛 | 当前证据 |
|---|---|---|---|---|---|
| **A. 宿主普通用户**（uid≠0，非容器） | 该用户权限 | 若内核 5.10 未回移修复 + `tls` 可用 + 无 seccomp/AppArmor 阻断 → **可直接到宿主 root**（公开利用称默认配置六大家族 <1s） | 若内核未修 + `sctp` 可用 → **可直接到宿主 root**（腾讯在 Debian 验证） | 无（本地提权即宿主 root） | 身份 `UNKNOWN` |
| **B. 容器内普通用户** | 容器内该用户 | 内核漏洞作用于共享内核；需逃逸条件（公开称"特定条件"可逃逸）；受 seccomp/userns 映射影响 | 已验证 Docker→宿主 root；受 userns/seccomp 影响 | userns 映射、seccomp、AppArmor、容器配置 | 身份 `UNKNOWN` |
| **C. 容器内 UID 0** | 容器内 root（namespace root + 默认 caps） | 同 B；**容器内 UID 0 ≠ 宿主 root** | 同 B；仍需内核漏洞逃逸 | 是否 privileged、挂载、`docker.sock` 权限、userns 映射 | 身份 `UNKNOWN` |
| **D. 宿主 UID 0** | 已是宿主 root | 不需要 | 不需要 | 无 | 身份 `UNKNOWN` |

## 2. 判定规则（拿到快照后）

1. `ps -eo user,uid,args | grep node` + `/proc/<pid>/uid_map` + `/proc/<pid>/cgroup` + `mountinfo` → 定位到 A/B/C/D 哪一行。
2. 行 A：查 `uname -a` + `apt changelog linux-image-$(uname -r)` 是否含 CVE-2026-145930 / CVE-2026-64564；查 `lsmod`/`modinfo` 的 `tls`/`sctp`；查 `Seccomp`/`NoNewPrivs`/AppArmor → 两者均条件候选。
3. 行 B/C：额外查 `kernel.unprivileged_userns_clone`、`user.max_user_namespaces`、docker seccomp profile、`docker inspect`（Privileged/CapAdd/Binds）、`/var/run/docker.sock` 权限 → 判断逃逸条件。
4. 行 D：已是宿主 root，本阶段结束。

## 3. 禁止

- 不把内核候选写成"已提权成功"；
- 不把容器内 UID 0 写成宿主 root；
- 不在生产目标执行提权、不修改内核/模块/启动项/服务配置。
