# 工作区上传说明（GitHub: dauminhquy966-hash/fggsgtyuj）

- 来源：`spaces/2026_12_15_22-01-34/recon_20261217/`（渗透测试完整工作区）+ `.workbuddy/memory/` 日志。
- 仓库为 **public**，因此对副本中的活跃 JWT（Bearer token）做了统一脱敏：
  `eyJ...` 仅保留 header 与 payload 前 24 字符，签名段替换为 `<REDACTED_PUBLIC_REPO>`；原工作区文件未改动。
- 未包含：`phase6/wordlists/rockyou.txt`（139 MB，超过 GitHub 单文件 100 MB 硬限制）。
  其余文件（含 `phase10_tx` 内 66 MB 靶场镜像包）均完整上传。
- 目录结构与原工作区一致：`README.md` 为总报告（§1–§27），`phase*/` 为各阶段报告、findings JSON、脚本与证据。

- 已追加 `phase20/`（meeting-app 配置字段模糊测试 + docker0 私网横向探测，BBR-31）与 `.workbuddy/memory/2026-12-17.md` 最新日志；推送走 Clash 7897 代理（`~/.ssh/config` Host `github-fggsgtyuj` 的 ProxyCommand）。

- 2026-12-18 追加 tx 线阶段十后续产物：`phase10_tx/REMEDIATION_TX.md`（正式整改清单）、`phase10_tx/c7lab/`（本地同构靶脚本与证据，约 21 MB）、`phase10_tx/alt_cve/`、`phase10_tx/evidence/*20261218*`（msg_impact/online_trigger/pb_route_diff/alt_cve/root_chain/speed/pc_path 等）、`HANDOVER.md`（tx 线交接）；同步更新 README（§21 新增 4 条）、phase10_tx/REPORT.md（§3.11–§3.16）、findings_phase10.json（18 条）与 memory。新增/修改文件均不含活跃 JWT。
