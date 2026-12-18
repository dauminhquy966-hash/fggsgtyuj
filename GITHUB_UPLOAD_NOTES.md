# 工作区上传说明（GitHub: dauminhquy966-hash/fggsgtyuj）

- 来源：`spaces/2026_12_15_22-01-34/recon_20261217/`（渗透测试完整工作区）+ `.workbuddy/memory/` 日志。
- 仓库为 **public**，因此对副本中的活跃 JWT（Bearer token）做了统一脱敏：
  `eyJ...` 仅保留 header 与 payload 前 24 字符，签名段替换为 `<REDACTED_PUBLIC_REPO>`；原工作区文件未改动。
- 未包含：`phase6/wordlists/rockyou.txt`（139 MB，超过 GitHub 单文件 100 MB 硬限制）。
  其余文件（含 `phase10_tx` 内 66 MB 靶场镜像包）均完整上传。
- 目录结构与原工作区一致：`README.md` 为总报告（§1–§27），`phase*/` 为各阶段报告、findings JSON、脚本与证据。

- 已追加 `phase20/`（meeting-app 配置字段模糊测试 + docker0 私网横向探测，BBR-31）与 `.workbuddy/memory/2026-12-17.md` 最新日志；推送走 Clash 7897 代理（`~/.ssh/config` Host `github-fggsgtyuj` 的 ProxyCommand）。

- 2026-12-18 追加 tx 线阶段十后续产物：`phase10_tx/REMEDIATION_TX.md`（正式整改清单）、`phase10_tx/c7lab/`（本地同构靶脚本与证据，约 21 MB）、`phase10_tx/alt_cve/`、`phase10_tx/evidence/*20261218*`（msg_impact/online_trigger/pb_route_diff/alt_cve/root_chain/speed/pc_path 等）、`HANDOVER.md`（tx 线交接）；同步更新 README（§21 新增 4 条）、phase10_tx/REPORT.md（§3.11–§3.16）、findings_phase10.json（18 条）与 memory。新增/修改文件均不含活跃 JWT。

- 2026-12-18 追加 tx 线阶段十后续产物：`phase10_tx/CVE_GAP_HUNT_20261218.md`（逐服务 CVE 缺口排查）、`phase10_tx/ROOT_CHAIN_GAP_ANALYSIS_20261218.md`（root 链缺口→CVE→前提可否创造矩阵）、`phase10_tx/pkgkit_probe_vm.py` / `pkgkit_setup_vm.sh`、`c7lab/scripts/vm310/vm310_httpd_reach.sh`、`evidence/pkgkit_lpe_vm310_20261218.txt`、`evidence/vm310_httpd_reach_20261218.txt`、`evidence/apk_probe/`、`evidence/recon_panel_all/`、`evidence/panel_api_matrix_20261218.*`、`evidence/gw_disc_20261218.*`、`evidence/pb_join_oracle_20261218.*`、`evidence/post_auth_matrix_20261218.txt`、`evidence/edge_probe2_20261218.txt`、`evidence/app_token_probe_20261218.txt` 及对应探测脚本；同步 README §21、phase10_tx/REPORT.md §3.25–§3.29、findings_phase10.json（37 条）、HANDOVER.md、phase23/REMEDIATION_BBR.md（BBR-33）、phase25 evidence/evidence_public、memory。推送 commit `9b01a2c`（走 ssh.github.com:443 直连，Clash 7897 未运行）。

- 2026-12-18 22:45 追加 PHASE32-B（TX nginx worker SELinux 运行态画像）：`phase32b/REPORT.md`、`phase32b/runtime_snapshot.json`、`phase32b/root_boundary_matrix.md`、`phase32b/collect_host_snapshot.sh`、`phase32b/update_docs_phase32b.py`；同步 README §21、HANDOVER §8（PHASE32B-01）、memory。快照未提供 → 9 项全 UNKNOWN。
